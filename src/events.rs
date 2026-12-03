//! 连接事件记录：系统事件（启动/停止/配置加载/滚动/降级）+ 客户端连接事件（连接/断开）。
//!
//! 设计约束（性能优先）：
//! - 关闭时热路径只有一次 `AtomicBool` 读，连 channel 都不创建，零分配。
//! - 开启时热路径 = `Arc::clone` + 一次 `try_send`（有界队列，满则丢弃并计数），绝不 await / 加锁 / format!。
//! - 写盘在独立 OS 线程，批量事务写 SQLite，WAL + synchronous=NORMAL。
//! - 任何磁盘/DB 错误都 fail-open：代理主路径不受影响。
//! - 断开事件由 `ConnGuard::drop` 兜底，不会因为提前 return 丢行。
//! - 实时流（events.stream）与本文件共用同一出口：`publish_to` 是唯一发送点，
//!   `receiver_count()==0` 时直接丢弃，不序列化、不分配、不回放。

use crate::config::{ClientEventsConfig, EventsConfig, SystemEventsConfig};
use rusqlite::{params, Connection};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::sync::broadcast;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const EV_CONNECT: &str = "connect";
pub const EV_DISCONNECT: &str = "disconnect";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientProto {
    Http,
    Https,
    Socks5,
    Ws,
    TcpTunnel,
    Webssh,
}

impl ClientProto {
    pub fn as_str(self) -> &'static str {
        match self {
            ClientProto::Http => "http",
            ClientProto::Https => "https",
            ClientProto::Socks5 => "socks5",
            ClientProto::Ws => "ws",
            ClientProto::TcpTunnel => "tcp_tunnel",
            ClientProto::Webssh => "webssh",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerProto {
    Direct,
    HttpProxy,
    Socks5Proxy,
    WsProxy,
}

impl ServerProto {
    pub fn as_str(self) -> &'static str {
        match self {
            ServerProto::Direct => "direct",
            ServerProto::HttpProxy => "http_proxy",
            ServerProto::Socks5Proxy => "socks5_proxy",
            ServerProto::WsProxy => "ws_proxy",
        }
    }
}

/// 断开原因。`RestartReconciled` 只出现在开机补写的行里。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Normal,
    ClientReset,
    UpstreamErr,
    Timeout,
    Shutdown,
    Aborted,
    RestartReconciled,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Normal => "normal",
            Reason::ClientReset => "client_reset",
            Reason::UpstreamErr => "upstream_err",
            Reason::Timeout => "timeout",
            Reason::Shutdown => "shutdown",
            Reason::Aborted => "aborted",
            Reason::RestartReconciled => "restart_reconciled",
        }
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 连接元信息：建连时一次构造，连接/断开两条事件共享（Arc，无拷贝）。
#[derive(Debug)]
struct ConnMeta {
    boot_id: i64,
    conn_id: i64,
    client_ip: String,
    client_proto: &'static str,
    server_proto: &'static str,
    user: Option<String>,
    rule: String,
    upstream: String,
    target_host: String,
    target_port: u16,
    started_ms: i64,
    started_at: Instant,
}

#[derive(Debug)]
pub struct Ev {
    meta: Arc<ConnMeta>,
    event: &'static str,
    ts_ms: i64,
    reason: Option<&'static str>,
    bytes_in: u64,
    bytes_out: u64,
    duration_ms: u64,
    reconciled: bool,
}

enum Msg {
    Client(Box<Ev>),
    System {
        ts_ms: i64,
        event: String,
        detail: String,
    },
    Ctl(Ctl),
    Stop,
}

struct Ctl {
    client_enabled: bool,
    system_enabled: bool,
    client: ClientEventsConfig,
    system: SystemEventsConfig,
}

struct ClientParams {
    dir: PathBuf,
    flush_interval: Duration,
    batch_max_rows: usize,
    table_max_rows: u64,
    table_max_days: u64,
    max_history_tables: usize,
}

impl ClientParams {
    fn from_cfg(c: &ClientEventsConfig) -> Self {
        Self {
            dir: PathBuf::from(&c.db_dir),
            flush_interval: Duration::from_millis(c.flush_interval_ms.max(50)),
            batch_max_rows: c.batch_max_rows.max(1),
            table_max_rows: c.table_max_rows.max(1),
            table_max_days: c.table_max_days.max(1),
            max_history_tables: c.max_history_tables,
        }
    }
}

/// 对外句柄：挂在 AppState 上，热路径只碰 `client_enabled`。
pub struct Events {
    tx: Option<SyncSender<Msg>>,
    client_enabled: AtomicBool,
    boot_id: i64,
    seq: AtomicU64,
    dropped: AtomicU64,
    stopped: Arc<AtomicBool>,
    /// 实时广播出口。唯一的 `send` 在 `emit_event`；没有订阅者时整条链零成本。
    stream: Option<broadcast::Sender<Arc<str>>>,
    stream_subs: Arc<AtomicUsize>,
    /// 事件同时打 tracing（target=pxy.event）
    stream_log: bool,
}

/// 事件流订阅名额守卫：Drop 时归还计数，保证异常退出也不会漏减。
pub struct StreamSlot {
    subs: Arc<AtomicUsize>,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.subs.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 统一事件出口。**先判定是否需要产出，再序列化**：
/// - 无订阅者且未开事件日志 → 直接返回，零分配；
/// - 需要时只序列化一次，日志与广播共用同一份 JSON。
fn emit_event(
    tx: Option<&broadcast::Sender<Arc<str>>>,
    log_on: bool,
    kind: &str,
    event: &str,
    build: impl FnOnce() -> serde_json::Value,
) {
    let want_stream = tx.map_or(false, |t| t.receiver_count() > 0);
    // 日志侧也要先判级别：level=warn 时 info 被过滤，就不该白做一次序列化
    // metric 是高频采样（每 10s 一条），默认级别下不落日志，避免刷屏；需要时用 debug 打开
    let metric = kind == "metric";
    let want_log = log_on
        && if metric {
            tracing::enabled!(target: "pxy.event", tracing::Level::DEBUG)
        } else {
            tracing::enabled!(target: "pxy.event", tracing::Level::INFO)
        };
    if !want_stream && !want_log {
        return;
    }
    let env = serde_json::json!({
        "v": 1,
        "ts": now_ms(),
        "type": kind,
        "event": event,
        "data": build(),
    });
    let Ok(text) = serde_json::to_string(&env) else {
        return;
    };
    if want_log {
        if metric {
            tracing::debug!(target: "pxy.event", "{text}");
        } else {
            tracing::info!(target: "pxy.event", "{text}");
        }
    }
    if want_stream {
        if let Some(t) = tx {
            let _ = t.send(Arc::from(text));
        }
    }
}

impl Events {
    /// 启动写线程。`client.enable=false` 时不创建 channel（热路径零成本）。
    pub fn start(cfg: &EventsConfig) -> Arc<Events> {
        let boot_id = now_ms() / 1000;
        let any_enabled = cfg.client.enable || cfg.system.enable || cfg.stream.enable;
        // stream 独立于落盘开关：只开流不落库是合法配置
        let stream = if cfg.stream.enable {
            let (tx, rx) = broadcast::channel::<Arc<str>>(cfg.stream.queue.max(16));
            drop(rx); // 不留内部订阅者，receiver_count() 才等于真实客户端数
            Some(tx)
        } else {
            None
        };
        let mut tx = None;
        let stopped = Arc::new(AtomicBool::new(false));

        if any_enabled {
            let cap = cfg.client.queue_capacity.max(64);
            let (sender, rx) = sync_channel::<Msg>(cap);
            let params = ClientParams::from_cfg(&cfg.client);
            let sys = cfg.system.clone();
            let client_enabled = cfg.client.enable;
            let stopped2 = Arc::clone(&stopped);
            match std::thread::Builder::new()
                .name("pxy-events".to_string())
                .spawn(move || {
                    let mut w = Writer::new(params, sys, client_enabled, boot_id);
                    w.run(rx);
                    stopped2.store(true, Ordering::Relaxed);
                }) {
                Ok(_) => tx = Some(sender),
                Err(e) => {
                    tracing::warn!("events writer thread spawn failed: {e}; event recording disabled");
                }
            }
        }

        let ev = Arc::new(Events {
            tx,
            client_enabled: AtomicBool::new(cfg.client.enable),
            boot_id,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            stopped,
            stream,
            stream_subs: Arc::new(AtomicUsize::new(0)),
            stream_log: cfg.stream.log,
        });
        ev.system(
            "启动",
            &format!(
                "boot_id={} client_events={} system_events={}",
                ev.boot_id, cfg.client.enable, cfg.system.enable
            ),
        );
        ev
    }

    /// 读取最近一条系统事件（启动时判断上次是否异常退出）。
/// 首次启动 / 未开启 / DB 不可读统一返回 None，绝不影响启动。
pub fn last_system_event(db_dir: &str) -> Option<(String, String)> {
    let path = std::path::Path::new(db_dir).join("system.db");
    if !path.exists() {
        return None;
    }
    let conn = rusqlite::Connection::open(&path).ok()?;
    // 只看生命周期事件（启动/停止）：中间的「异常退出」「配置加载」「启动」诊断记录不能干扰判断，
    // 否则上一条恰好是「异常退出」时会漏记本次崩溃。
    conn.query_row(
        "SELECT event, detail FROM system_events WHERE event IN ('启动','停止') ORDER BY id DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )
    .ok()
}

pub fn boot_id(&self) -> i64 {
        self.boot_id
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 运行中重配：只发参数，不重置缓冲/轮转状态。
    pub fn reconfigure(&self, cfg: &EventsConfig) {
        let prev_client = self.client_enabled.load(Ordering::Relaxed);
        self.client_enabled
            .store(cfg.client.enable, Ordering::Relaxed);
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(Msg::Ctl(Ctl {
                client_enabled: cfg.client.enable,
                system_enabled: cfg.system.enable,
                client: cfg.client.clone(),
                system: cfg.system.clone(),
            }));
        }
        self.system_db_only(
            "配置加载",
            &format!("client_events {}→{}", prev_client, cfg.client.enable),
        );
    }

    /// 记录系统事件（量小，直接入队；队列满就丢）。
    pub fn system(&self, event: &str, detail: &str) {
        self.system_db_only(event, detail);
        // 生命周期/配置类事件给外部一个稳定的英文 code，中文仍留在 SQLite 里给人看
        let code = match event {
            "启动" => "service.start",
            "停止" => "service.stop",
            "配置加载" => "config.reload",
            _ => "system",
        };
        emit_event(self.stream.as_ref(), self.stream_log, "system", code, || {
            serde_json::json!({ "detail": detail, "label": event })
        });
    }

    /// 只写审计库、不对外广播（事件开关自身的重配属于内部噪声）。
    fn system_db_only(&self, event: &str, detail: &str) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(Msg::System {
                ts_ms: now_ms(),
                event: event.to_string(),
                detail: detail.to_string(),
            });
        }
    }

    /// 只走事件流/日志、不落 SQLite 的状态事件（隧道绑定、指标快照等）。
    pub fn note(&self, event: &str, build: impl FnOnce() -> serde_json::Value) {
        emit_event(self.stream.as_ref(), self.stream_log, "state", event, build);
    }

    /// 定期指标快照：吞吐曲线数据源，下游不必自己轮询。
    pub fn metric(&self, event: &str, build: impl FnOnce() -> serde_json::Value) {
        emit_event(self.stream.as_ref(), self.stream_log, "metric", event, build);
    }

    /// 事件流订阅：返回 None 表示流未开启。
    pub fn subscribe(&self) -> Option<broadcast::Receiver<Arc<str>>> {
        self.stream.as_ref().map(|tx| tx.subscribe())
    }

    /// 抢一个订阅名额（`max` 为上限）。超限返回 None，调用方回 429。
    pub fn subscribe_slot(&self, max: usize) -> Option<StreamSlot> {
        if self.stream.is_none() {
            return None;
        }
        let n = self.stream_subs.fetch_add(1, Ordering::AcqRel);
        if n >= max.max(1) {
            self.stream_subs.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(StreamSlot {
            subs: Arc::clone(&self.stream_subs),
        })
    }

    /// 当前在线订阅数（给 /healthz 或运维看）。
    pub fn stream_subscribers(&self) -> usize {
        self.stream_subs.load(Ordering::Relaxed)
    }

    /// 建连事件构造入口。关闭时返回 None —— 调用方用 `if let Some(g)` 即可，不产生任何分配。
    pub fn conn(
        &self,
        client_ip: IpAddr,
        client_proto: ClientProto,
        server_proto: ServerProto,
        user: Option<&str>,
        rule: &str,
        upstream: impl Into<String>,
        target_host: &str,
        target_port: u16,
    ) -> Option<ConnGuard> {
        // 连接明细只落 SQLite（日志页/审计用），不占事件流通道。
        let enabled = self.client_enabled.load(Ordering::Relaxed);
        if !enabled {
            return None;
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let meta = Arc::new(ConnMeta {
            boot_id: self.boot_id,
            conn_id: (self.boot_id << 24) | (seq as i64 & 0xFF_FFFF),
            client_ip: client_ip.to_string(),
            client_proto: client_proto.as_str(),
            server_proto: server_proto.as_str(),
            user: user.map(str::to_string),
            rule: rule.to_string(),
            upstream: upstream.into(),
            target_host: target_host.to_string(),
            target_port,
            started_ms: now_ms(),
            started_at: Instant::now(),
        });
        tracing::debug!(
            conn_id = meta.conn_id,
            proto = meta.client_proto,
            target = %format!("{}:{}", meta.target_host, meta.target_port),
            "events: connect enqueued"
        );
        let ev = Ev {
            meta: Arc::clone(&meta),
            event: EV_CONNECT,
            ts_ms: meta.started_ms,
            reason: None,
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 0,
            reconciled: false,
        };
        let mut guard = ConnGuard {
            sink: None,
            meta: Some(meta),
            finished: false,
        };
        if let Some(tx) = &self.tx {
            match tx.try_send(Msg::Client(Box::new(ev))) {
                Ok(()) => guard.sink = Some(tx.clone()),
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Some(guard)
    }

    /// 进程退出前：把队列冲掉、写 stop 事件、让写线程退出（最多等 2s）。
    pub fn shutdown(&self) {
        // 「停止」由写线程在处理 Msg::Stop 时落库（保证排在已入队事件之后），此处不再重复。
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(Msg::Stop);
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if self.stopped.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// 连接守卫：`finish` 显式收尾，`drop` 兜底（保证不会出现"有连接无断开"）。
pub struct ConnGuard {
    sink: Option<SyncSender<Msg>>,
    meta: Option<Arc<ConnMeta>>,
    finished: bool,
}

impl ConnGuard {
    pub fn finish(mut self, reason: Reason, bytes_in: u64, bytes_out: u64) {
        self.finish_inner(reason, bytes_in, bytes_out);
    }

    /// 借用式结束（Drop 时会因 finished 已置位而空转），便于在 `Option<ConnGuard>` 上多次分支使用。
    pub fn finish_ref(&mut self, reason: Reason, bytes_in: u64, bytes_out: u64) {
        self.finish_inner(reason, bytes_in, bytes_out);
    }

    fn finish_inner(&mut self, reason: Reason, bytes_in: u64, bytes_out: u64) {
        if self.finished {
            return;
        }
        self.finished = true;
        let (sink, meta) = (self.sink.take(), self.meta.take());
        let Some(meta) = meta else { return };
        let duration_ms = meta.started_at.elapsed().as_millis() as u64;
        let Some(sink) = sink else { return };
        let ev = Ev {
            meta,
            event: EV_DISCONNECT,
            ts_ms: now_ms(),
            reason: Some(reason.as_str()),
            bytes_in,
            bytes_out,
            duration_ms,
            reconciled: false,
        };
        let _ = sink.try_send(Msg::Client(Box::new(ev)));
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finish_inner(Reason::Aborted, 0, 0);
        }
    }
}

const INSERT_SQL: &str = "INSERT INTO events (boot_id, conn_id, event, ts_ms, client_proto, server_proto, client_ip, \
     user, rule, upstream, target_host, target_port, reason, bytes_in, bytes_out, duration_ms, reconciled) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)";

fn insert_batch(db: &mut ClientDb, evs: &[Ev]) -> anyhow::Result<()> {
    let tx = db.conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(INSERT_SQL)?;
        for ev in evs {
            stmt.execute(params![
                ev.meta.boot_id,
                ev.meta.conn_id,
                ev.event,
                ev.ts_ms,
                ev.meta.client_proto,
                ev.meta.server_proto,
                ev.meta.client_ip,
                ev.meta.user.as_deref(),
                ev.meta.rule,
                ev.meta.upstream,
                ev.meta.target_host,
                ev.meta.target_port as i64,
                ev.reason,
                ev.bytes_in as i64,
                ev.bytes_out as i64,
                ev.duration_ms as i64,
                if ev.reconciled { 1i64 } else { 0i64 },
            ])?;
        }
    }
    tx.commit()?;
    db.rows += evs.len() as u64;
    Ok(())
}

struct ClientDb {
    conn: Connection,
    path: PathBuf,
    opened_ms: i64,
    rows: u64,
}

#[allow(dead_code)]
struct SystemDb {
    conn: Connection,
    path: PathBuf,
}

struct Writer {
    params: ClientParams,
    system_cfg: SystemEventsConfig,
    client_enabled: bool,
    system_enabled: bool,
    client: Option<ClientDb>,
    system: Option<SystemDb>,
    degraded: bool,
    boot_id: i64,
    wrote_degrade: bool,
    reconciled_count: u64,
}

impl Writer {
    fn new(
        params: ClientParams,
        system_cfg: SystemEventsConfig,
        client_enabled: bool,
        boot_id: i64,
    ) -> Self {
        let system_enabled = system_cfg.enable;
        let mut w = Writer {
            params,
            system_cfg,
            client_enabled,
            system_enabled,
            client: None,
            system: None,
            degraded: false,
            boot_id,
            wrote_degrade: false,
            reconciled_count: 0,
        };
        if w.system_enabled {
            if let Err(e) = w.open_system() {
                w.mark_degraded("open system db", &e);
            }
        }
        if w.client_enabled {
            match w.open_client() {
                Ok(()) => {
                    if let Err(e) = w.reconcile() {
                        w.emit_system("降级", &format!("开机对账失败: {e}"));
                    }
                }
                Err(e) => w.mark_degraded("open client db", &e),
            }
        }
        let reconciled = w.reconciled_count;
        if reconciled > 0 {
            w.emit_system(
                "启动",
                &format!("开机对账补写 {reconciled} 条未断开记录 boot_id={}", w.boot_id),
            );
        }
        w
    }

    fn run(&mut self, rx: Receiver<Msg>) {
        let mut pending: Vec<Ev> = Vec::with_capacity(self.params.batch_max_rows);
        let mut next_tick = Instant::now() + self.params.flush_interval;
        loop {
            let wait = next_tick
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            match rx.recv_timeout(wait) {
                Ok(Msg::Client(ev)) => {
                    tracing::debug!(event = ev.event, "events: dequeued");
                    pending.push(*ev);
                    if pending.len() >= self.params.batch_max_rows {
                        self.flush(&mut pending);
                        self.maybe_rotate();
                        next_tick = Instant::now() + self.params.flush_interval;
                    }
                }
                Ok(Msg::System { ts_ms, event, detail }) => {
                    self.flush(&mut pending);
                    self.write_system(ts_ms, &event, "system", &detail);
                    next_tick = Instant::now() + self.params.flush_interval;
                }
                Ok(Msg::Ctl(ctl)) => {
                    self.flush(&mut pending);
                    self.maybe_rotate();
                    self.apply_ctl(ctl);
                    next_tick = Instant::now() + self.params.flush_interval;
                }
                Ok(Msg::Stop) => {
                    self.flush(&mut pending);
                    self.emit_system("停止", "writer stop requested");
                    break;
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.flush(&mut pending);
                    self.maybe_rotate();
                    next_tick = Instant::now() + self.params.flush_interval;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.flush(&mut pending);
                    self.maybe_rotate();
                    break;
                }
            }
        }
        // 收尾：把 WAL 落盘，避免容器被 kill 后留一堆 -wal。
        if let Some(db) = self.client.take() {
            let _ = db.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    fn apply_ctl(&mut self, ctl: Ctl) {
        let was_client = self.client_enabled;
        let was_system = self.system_enabled;
        self.client_enabled = ctl.client_enabled;
        self.system_enabled = ctl.system_enabled;

        let mut new_params = ClientParams::from_cfg(&ctl.client);
        if new_params.dir != self.params.dir {
            self.emit_system("配置加载", "client db_dir 变更需重启，本次忽略目录变更");
            new_params.dir = self.params.dir.clone();
        }
        self.params = new_params;
        self.system_cfg = ctl.system;

        if !self.system_enabled {
            self.system = None;
        } else if self.system.is_none() {
            if let Err(e) = self.open_system() {
                self.mark_degraded("open system db", &e);
            }
        }
        if !self.client_enabled {
            self.client = None;
        } else if self.client.is_none() {
            if let Err(e) = self.open_client() {
                self.mark_degraded("open client db", &e);
            }
        }
        if was_client != self.client_enabled || was_system != self.system_enabled {
            self.emit_system("配置加载", "事件记录开关已按批次边界切换");
        }
    }

    fn flush(&mut self, pending: &mut Vec<Ev>) {
        if pending.is_empty() {
            return;
        }
        if !self.client_enabled {
            pending.clear();
            return;
        }
        if self.client.is_none() {
            if let Err(e) = self.open_client() {
                self.mark_degraded("open client db", &e);
                pending.clear();
                return;
            }
        }
        let n = pending.len() as u64;
        let result = match self.client.as_mut() {
            Some(db) => insert_batch(db, pending),
            None => {
                pending.clear();
                return;
            }
        };
        pending.clear();
        match result {
            Ok(()) => tracing::debug!(rows = n, "events: batch flushed"),
            Err(e) => {
                tracing::warn!("events: batch write failed: {e}");
                self.client = None;
                self.mark_degraded("write batch", &e);
                self.emit_system("降级", &format!("本批 {n} 行写入失败，已丢弃: {e}"));
            }
        }
    }

    fn maybe_rotate(&mut self) {
        let (rows, age_days, old_path) = match self.client.as_ref() {
            Some(db) => (
                db.rows,
                (now_ms() - db.opened_ms) as f64 / 86_400_000.0,
                db.path.clone(),
            ),
            None => return,
        };
        if rows < self.params.table_max_rows && age_days < self.params.table_max_days as f64 {
            return;
        }
        let reason = if rows >= self.params.table_max_rows { "rows" } else { "age" };
        match self.rotate_segment() {
            Ok(new_path) => {
                let old = old_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let new = new_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                self.emit_system(
                    "滚动",
                    &format!("reason={reason} old={old} rows={rows} new={new}"),
                );
            }
            Err(e) => {
                self.mark_degraded("rotate", &e);
                self.emit_system("降级", &format!("滚动失败: {e}"));
            }
        }
    }

    fn rotate_segment(&mut self) -> anyhow::Result<PathBuf> {
        if let Some(db) = self.client.take() {
            let _ = db.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            drop(db.conn);
            let name = db
                .path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "client.db".to_string());
            let hist = db.path.with_file_name(format!("hist_{name}"));
            std::fs::rename(&db.path, &hist)
                .map_err(|e| anyhow::anyhow!("rename {} -> {}: {e}", db.path.display(), hist.display()))?;
            for suffix in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{}", db.path.display(), suffix));
            }
        }
        self.open_client()?;
        self.prune_history();
        Ok(self
            .client
            .as_ref()
            .map(|d| d.path.clone())
            .unwrap_or_default())
    }

    fn prune_history(&self) {
        let Ok(rd) = std::fs::read_dir(&self.params.dir) else { return };
        let mut hist: Vec<(SystemTime, PathBuf)> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("hist_client_") && name.ends_with(".db") {
                    let m = e.metadata().and_then(|m| m.modified()).ok()?;
                    Some((m, e.path()))
                } else {
                    None
                }
            })
            .collect();
        if hist.len() <= self.params.max_history_tables {
            return;
        }
        hist.sort_by_key(|(m, _)| *m);
        let del = hist.len() - self.params.max_history_tables;
        for (_, p) in hist.into_iter().take(del) {
            let _ = std::fs::remove_file(&p);
            for suffix in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{}", p.display(), suffix));
            }
        }
    }

    fn open_client(&mut self) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.params.dir)?;
        let (path, opened_ms) = match newest_segment(&self.params.dir) {
            Some((p, m)) => (p, m),
            None => (self.params.dir.join(new_segment_name()), now_ms()),
        };
        let conn = Connection::open(&path)?;
        init_client_db(&conn)?;
        let rows = count_rows(&conn).unwrap_or(0);
        self.client = Some(ClientDb { conn, path, opened_ms, rows });
        Ok(())
    }

    fn open_system(&mut self) -> anyhow::Result<()> {
        let dir = PathBuf::from(&self.system_cfg.db_dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("system.db");
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;\n\
             PRAGMA synchronous=NORMAL;\n\
             CREATE TABLE IF NOT EXISTS system_events (\
               id INTEGER PRIMARY KEY AUTOINCREMENT,\
               ts_ms INTEGER NOT NULL,\
               event TEXT NOT NULL,\
               operator TEXT NOT NULL,\
               detail TEXT NOT NULL);",
        )?;
        self.system = Some(SystemDb { conn, path });
        Ok(())
    }

    fn write_system(&mut self, ts_ms: i64, event: &str, operator: &str, detail: &str) {
        if !self.system_enabled {
            return;
        }
        if self.system.is_none() {
            if let Err(e) = self.open_system() {
                self.mark_degraded("open system db", &e);
                return;
            }
        }
        let Some(sys) = self.system.as_ref() else { return };
        let r = sys
            .conn
            .prepare_cached("INSERT INTO system_events (ts_ms, event, operator, detail) VALUES (?1, ?2, ?3, ?4)")
            .and_then(|mut s| s.execute(params![ts_ms, event, operator, detail]));
        if let Err(e) = r {
            self.system = None;
            self.mark_degraded("write system event", &e);
        }
    }

    fn emit_system(&mut self, event: &str, detail: &str) {
        self.write_system(now_ms(), event, "system", detail);
    }

    fn mark_degraded(&mut self, where_: &str, e: &(impl std::fmt::Display + ?Sized)) {
        self.degraded = true;
        tracing::warn!("events degraded at {where_}: {e}");
        if !self.wrote_degrade {
            self.wrote_degrade = true;
            self.write_system(now_ms(), "降级", "system", &format!("{where_}: {e}"));
        }
    }

    /// 开机对账：把上一段里"有 connect 无 disconnect"的行补上 reconciled 断开。
    fn reconcile(&mut self) -> anyhow::Result<()> {
        let Some(db) = self.client.as_mut() else { return Ok(()) };
        let rows: Vec<(
            i64,
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            i64,
        )> = {
            let mut stmt = db.conn.prepare(
                "SELECT conn_id, client_ip, client_proto, user, rule, upstream, target_host, target_port \
                 FROM events WHERE event = 'connect' \
                   AND conn_id NOT IN (SELECT conn_id FROM events WHERE event = 'disconnect')",
            )?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        if rows.is_empty() {
            return Ok(());
        }
        let count = rows.len() as u64;
        let now = now_ms();
        let boot_id = self.boot_id;
        {
            let tx = db.conn.transaction()?;
            {
                let mut ins = tx.prepare(
                    "INSERT INTO events (boot_id, conn_id, event, ts_ms, client_proto, server_proto, client_ip, \
                      user, rule, upstream, target_host, target_port, reason, bytes_in, bytes_out, duration_ms, reconciled) \
                     VALUES (?1, ?2, 'disconnect', ?3, ?4, 'unknown', ?5, ?6, ?7, ?8, ?9, ?10, 'restart_reconciled', 0, 0, 0, 1)",
                )?;
                for (conn_id, ip, proto, user, rule, upstream, host, port) in rows.iter() {
                    ins.execute(params![
                        boot_id, conn_id, now, proto, ip, user, rule, upstream, host, *port,
                    ])?;
                }
            }
            tx.commit()?;
        }
        db.rows += count;
        self.reconciled_count = count;
        Ok(())
    }
}

fn init_client_db(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;\n\
         PRAGMA synchronous=NORMAL;\n\
         PRAGMA busy_timeout=5000;\n\
         CREATE TABLE IF NOT EXISTS events (\
           id INTEGER PRIMARY KEY AUTOINCREMENT,\
           boot_id INTEGER NOT NULL,\
           conn_id INTEGER NOT NULL,\
           event TEXT NOT NULL,\
           ts_ms INTEGER NOT NULL,\
           client_proto TEXT NOT NULL,\
           server_proto TEXT NOT NULL,\
           client_ip TEXT NOT NULL,\
           user TEXT,\
           rule TEXT NOT NULL,\
           upstream TEXT NOT NULL,\
           target_host TEXT NOT NULL,\
           target_port INTEGER NOT NULL,\
           reason TEXT,\
           bytes_in INTEGER NOT NULL DEFAULT 0,\
           bytes_out INTEGER NOT NULL DEFAULT 0,\
           duration_ms INTEGER NOT NULL DEFAULT 0,\
           reconciled INTEGER NOT NULL DEFAULT 0);\n\
         CREATE INDEX IF NOT EXISTS idx_events_conn ON events(conn_id);\n\
         CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_ms);",
    )?;
    Ok(())
}

fn count_rows(conn: &Connection) -> anyhow::Result<u64> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    Ok(n as u64)
}

fn new_segment_name() -> String {
    let secs = now_ms() / 1000;
    let (y, m, d, hh, mm, ss) = ts_parts(secs);
    format!("client_{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}.db")
}

/// 极简 UTC 分解，避免额外依赖。
fn ts_parts(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let mut y = 1970i64;
    let mut left = days;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let ydays = if leap { 366 } else { 365 };
        if left < ydays {
            break;
        }
        left -= ydays;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let months = [31i64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut m = 0usize;
    while m < 12 {
        let mdays = if m == 1 && leap { 29 } else { months[m] };
        if left < mdays {
            break;
        }
        left -= mdays;
        m += 1;
    }
    (
        y,
        (m + 1) as i64,
        left + 1,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
    )
}

/// 找最新的一段（按文件名时间戳，避免 mtime 被拷动影响）。
fn newest_segment(dir: &Path) -> Option<(PathBuf, i64)> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(String, PathBuf, i64)> = None;
    for e in rd.filter_map(|e| e.ok()) {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("client_") || !name.ends_with(".db") {
            continue;
        }
        let mtime = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if best
            .as_ref()
            .map(|(n, _, _)| name.as_str() > n.as_str())
            .unwrap_or(true)
        {
            best = Some((name, e.path(), mtime));
        }
    }
    best.map(|(_, p, m)| (p, m))
}

/// 把上游端点脱敏成 `scheme://host:port`：query/路径里的 token 一律不落表。
pub fn safe_upstream(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) => {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or("");
            let port = u
                .port_or_known_default()
                .unwrap_or(if matches!(scheme, "wss" | "https") { 443 } else { 80 });
            format!("{scheme}://{host}:{port}")
        }
        Err(_) => raw.split(['?', '#']).next().unwrap_or(raw).to_string(),
    }
}
