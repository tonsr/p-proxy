mod auth;
mod config;
mod dns;
mod model;
mod proxy;
mod socks5;
mod socks5_upstream;
mod tls;
mod ws_rate_limit;
mod events;
mod ws_upstream_raw;
mod ws_pool;
mod wss_ech;
mod ui;
mod metrics;
mod ws_server;
mod reverse;
mod exec_tunnel;
mod stats;

use crate::config::load_config;
use crate::dns::{parse_dns_groups, DnsManager};
use crate::model::{parse_rules, parse_users, users_by_name, CompiledRules};
use anyhow::Context;
use bytes::Bytes;
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use hyper::service::service_fn;
use hyper::{Request, Response};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use std::convert::Infallible;
use hyper_util::rt::tokio::TokioIo;
use tokio_rustls::TlsAcceptor;

const CONFIG_PATH: &str = "config.yaml";

/// 启动期定死的节点名（热加载不可改），用于错误页定位。
pub(crate) static NODE_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// 启动期定死的上游连接超时。
pub(crate) static UPSTREAM_TIMEOUT: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
/// 启动期定死的降级回切周期：粘滞在备选后多久重新尝试首选；0 = 永不回切。
pub(crate) static FAILOVER_SWITCH_BACK: std::sync::OnceLock<std::time::Duration> =
    std::sync::OnceLock::new();

pub(crate) fn node_name() -> &'static str {
    NODE_NAME.get().map(|s| s.as_str()).unwrap_or("")
}

/// 全局唯一的指标句柄：state 与转发热路径共用同一份。
pub(crate) static METRICS: std::sync::OnceLock<Arc<metrics::Metrics>> = std::sync::OnceLock::new();

pub(crate) fn metrics() -> Option<&'static Arc<metrics::Metrics>> {
    METRICS.get()
}

pub(crate) fn failover_switch_back() -> std::time::Duration {
    FAILOVER_SWITCH_BACK
        .get()
        .copied()
        .unwrap_or(std::time::Duration::from_secs(60))
}

pub(crate) fn upstream_timeout() -> std::time::Duration {
    UPSTREAM_TIMEOUT
        .get()
        .copied()
        .unwrap_or(std::time::Duration::from_secs(30))
}

#[derive(Clone)]
pub(crate) struct AppStateInner {
    pub config_path: String,
    pub cfg: Arc<config::Config>,
    pub users: Arc<std::collections::HashMap<String, model::User>>,
    pub rules: Arc<CompiledRules>,
    pub dns: Option<Arc<DnsManager>>,
    pub stats: Arc<stats::DailyStats>,
    /// 直连白名单（仅当 direct_access_white_list 非空时存在）；与 allow_direct_access 配合限制本地直连目标。
    pub direct_policy: Option<Arc<model::DirectAccessPolicy>>,
    /// ws_proxy 请求频率限制状态（按 IP 每分钟计数）。
    pub ws_proxy_rate_limiter: Arc<ws_rate_limit::WsProxyRateLimiter>,
    /// 事件记录句柄（客户端事件可热开关；关闭时热路径零成本）。
    pub events: Arc<events::Events>,
    /// 运行指标（metrics_enable 关闭时所有累加空转）。
    pub metrics: Arc<metrics::Metrics>,
    /// 端口隧道监听句柄（key = "规则名|隧道名"）。保存配置时按需增删，使隧道热生效。
    pub tunnels: std::collections::HashMap<String, TunnelHandle>,
    /// 反向隧道注册表（服务端侧）：对端声明的开放端口与挂起连接。
    pub reverse_hub: Arc<reverse::ReverseHub>,
}

/// 端口隧道的运行规格：一条隧道 = 本地监听地址 + 经某规则转发到某目标。
#[derive(Clone)]
pub(crate) struct TunnelSpec {
    pub key: String,
    pub rule_name: String,
    pub bind_addr: SocketAddr,
    pub target_host: String,
    pub target_port: u16,
    /// `target: exec:<命令行>` 时的命令；此时 target_host/target_port 只是占位，
    /// 不走任何上游，也不使用 rule。
    pub exec_cmd: Option<String>,
    pub rule: model::Rule,
}

impl TunnelSpec {
    /// 端点是否等价：等价则无需重启监听。
    fn same_endpoint(&self, o: &TunnelSpec) -> bool {
        self.bind_addr == o.bind_addr
            && self.target_host == o.target_host
            && self.target_port == o.target_port
            && self.exec_cmd == o.exec_cmd
            && self.rule_name == o.rule_name
    }
}

/// 隧道运行状态：用于 UI 状态灯。绑定失败不阻塞启动，只把原因记在这里。
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TunnelStatus {
    /// 已绑定成功，正在监听
    Listening,
    /// 绑定失败或监听任务异常退出，附原因
    Failed(String),
}

/// 运行中的隧道：规格 + 状态 + 监听任务句柄。
#[derive(Clone)]
pub(crate) struct TunnelHandle {
    pub spec: TunnelSpec,
    pub status: std::sync::Arc<std::sync::Mutex<TunnelStatus>>,
    /// 绑定失败时为 None
    pub handle: Option<std::sync::Arc<tokio::task::JoinHandle<anyhow::Result<()>>>>,
}

/// 从配置推导需要运行的隧道集合（跳过缺 bind_address、格式错误、找不到规则的条目）。
fn tunnel_specs(cfg: &config::Config, compiled: &CompiledRules) -> Vec<TunnelSpec> {
    let mut out = Vec::new();
    for rule_cfg in &cfg.proxy_server.rules {
        let Some(ref endpoints) = rule_cfg.tunnels else { continue };
        for ep in endpoints {
            let Some(ref bind_addr_str) = ep.bind_address else {
                tracing::warn!("tcp tunnel {} missing bind_address", ep.tunnel_name);
                continue;
            };
            let bind_addr: SocketAddr = match bind_addr_str.parse() {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(
                        "tcp tunnel {} invalid bind_address {}: {}",
                        ep.tunnel_name,
                        bind_addr_str,
                        e
                    );
                    continue;
                }
            };
            // exec 端点不走上游：target 写成 exec:<命令行>，accept 后直接 forkpty。
            let (target_host, target_port, exec_cmd) = match exec_tunnel::parse_target(&ep.target) {
                Some(cmd) => ("exec".to_string(), 0u16, Some(cmd.to_string())),
                None => {
                    let (h, p) = match ep.target.rfind(':') {
                        Some(i) => {
                            let host = ep.target[..i].to_string();
                            let port: u16 = ep.target[i + 1..].parse().unwrap_or(22);
                            (host, port)
                        }
                        None => (ep.target.clone(), 22u16),
                    };
                    (h, p, None)
                }
            };
            let Some(rule) = compiled.rules.iter().find(|r| r.name == rule_cfg.name).cloned() else {
                // exec 端点不需要上游，但 rule 名用于隧道归属与 UI 展示，仍然要求存在
                tracing::warn!("tcp tunnel {}: rule {} 不存在，跳过", ep.tunnel_name, rule_cfg.name);
                continue;
            };
            out.push(TunnelSpec {
                key: format!("{}|{}", rule_cfg.name, ep.tunnel_name),
                rule_name: rule_cfg.name.clone(),
                bind_addr,
                target_host,
                target_port,
                exec_cmd,
                rule,
            });
        }
    }
    out
}

/// 反向隧道：对有 `open-tunnels` 声明且上游为 ws/wss 的规则，各起一个常驻控制连接任务。
/// 控制连接断了会自动退避重连，监听落地在对端（B），本机只负责回连与本地 target 转发。
fn spawn_reverse_clients(cfg: &config::Config, compiled: &CompiledRules) {
    let node = node_name().to_string();
    let version = cfg.version.clone();
    for rc in &cfg.proxy_server.rules {
        let Some(decls) = rc.open_tunnels.as_ref().filter(|v| !v.is_empty()) else {
            continue;
        };
        let Some(rule) = compiled.rules.iter().find(|r| r.name == rc.name) else {
            tracing::warn!("reverse: rule {} 不存在，跳过 open-tunnels", rc.name);
            continue;
        };
        let ws_up = rule.targets.iter().find_map(|t| match t {
            model::UpstreamTarget::WsProxy {
                url_template,
                headers,
                wss_ech,
            } => Some((url_template.clone(), headers.clone(), wss_ech.clone())),
            _ => None,
        });
        let Some((url_template, headers, wss_ech)) = ws_up else {
            tracing::warn!(
                "reverse: rule {} 没有 ws/wss 上游，反向隧道需要 ws 上游",
                rc.name
            );
            continue;
        };
        let decls: Vec<reverse::TunnelDecl> = decls
            .iter()
            .map(|d| reverse::TunnelDecl {
                name: d.tunnel_name.clone(),
                target: d.target.clone(),
                registry: d.registry_address.clone(),
                kind: d.kind.clone(),
            })
            .collect();
        let client_cfg = reverse::ReverseClientConfig {
            rule_name: rc.name.clone(),
            url_template,
            headers,
            wss_ech,
            version: version.clone(),
            node: node.clone(),
            decls,
        };
        tokio::spawn(async move { reverse::run_client(client_cfg).await });
        tracing::info!(rule = %rc.name, "reverse: client task started");
    }
}

/// 启动隧道监听。绑定失败不当作致命错误：记 Failed 状态交给 UI 亮红灯，其余隧道照常工作。
fn spawn_tunnel(spec: TunnelSpec, events: Arc<events::Events>) -> TunnelHandle {
    let status = std::sync::Arc::new(std::sync::Mutex::new(TunnelStatus::Listening));
    let ev_key = spec.key.clone();
    let ev_bind = spec.bind_addr.to_string();
    let ev_target = match &spec.exec_cmd {
        Some(cmd) => format!("exec:{cmd}"),
        None => format!("{}:{}", spec.target_host, spec.target_port),
    };
    let std_listener = match std::net::TcpListener::bind(spec.bind_addr) {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("{e}");
            tracing::warn!(tunnel = %spec.key, bind = %spec.bind_addr, "tcp tunnel bind failed: {msg}");
            events.note("tunnel.fail", || {
                serde_json::json!({
                    "key": ev_key, "bind": ev_bind, "target": ev_target,
                    "reason": "bind_failed", "error": msg,
                })
            });
            *status.lock().unwrap() = TunnelStatus::Failed(msg);
            return TunnelHandle { spec, status, handle: None };
        }
    };
    if let Err(e) = std_listener.set_nonblocking(true) {
        let msg = format!("{e}");
        tracing::warn!(tunnel = %spec.key, "tcp tunnel set_nonblocking failed: {msg}");
        *status.lock().unwrap() = TunnelStatus::Failed(msg);
        return TunnelHandle { spec, status, handle: None };
    }
    let listener = match TcpListener::from_std(std_listener) {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("{e}");
            tracing::warn!(tunnel = %spec.key, "tcp tunnel from_std failed: {msg}");
            *status.lock().unwrap() = TunnelStatus::Failed(msg);
            return TunnelHandle { spec, status, handle: None };
        }
    };
    let bind_addr = spec.bind_addr;
    let rule = spec.rule.clone();
    let (host, port) = (spec.target_host.clone(), spec.target_port);
    let exec_cmd = spec.exec_cmd.clone();
    let key = spec.key.clone();
    events.note("tunnel.up", || {
        serde_json::json!({ "key": ev_key, "bind": ev_bind, "target": ev_target })
    });
    let st = std::sync::Arc::clone(&status);
    let handle = tokio::spawn(async move {
        let r = match exec_cmd {
            Some(cmd) => exec_tunnel::run_listener(listener, bind_addr, cmd).await,
            None => run_tcp_tunnel_listener(listener, bind_addr, rule, host, port, events).await,
        };
        if let Err(e) = &r {
            tracing::warn!(tunnel = %key, "tcp tunnel exited: {e:#}");
            *st.lock().unwrap() = TunnelStatus::Failed(format!("{e:#}"));
        }
        r
    });
    TunnelHandle { spec, status, handle: Some(std::sync::Arc::new(handle)) }
}

pub(crate) type AppState = Arc<RwLock<AppStateInner>>;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = load_config(CONFIG_PATH).context("read config.yaml")?;
    let _ = NODE_NAME.set(cfg.proxy_server.node_name.clone().unwrap_or_default());
    let _ = UPSTREAM_TIMEOUT.set(std::time::Duration::from_millis(
        cfg.proxy_server.upstream_timeout_ms.unwrap_or(30_000).max(1),
    ));
    let _ = FAILOVER_SWITCH_BACK.set(std::time::Duration::from_secs(
        cfg.proxy_server.failover_switch_back_secs.unwrap_or(60),
    ));
    // 事件流要报活跃连接/吞吐，所以开流时即便 metrics 关着也得计数（几个原子操作，成本可忽略）
    let metrics_on = cfg.proxy_server.metrics_enable || cfg.events.stream.enable;
    let _ = METRICS.set(Arc::new(metrics::Metrics::new(metrics_on)));

    // 降级留痕：审计类能力被关闭时，必须不受 log.enable 控制地打到 stderr，避免"静默降级"。
    if !cfg.proxy_server.log.as_ref().map(|l| l.enable).unwrap_or(false) {
        eprintln!("WARN: proxy_server.log.enable=false —— 运行日志未落盘，仅保留 stderr 关键事件");
    }
    if !metrics_on {
        eprintln!("WARN: metrics_enable=false —— 指标采集关闭，/metrics 不可用");
    }
    if !cfg.events.system.enable {
        eprintln!("WARN: events.system.enable=false —— 启动/停止事件不落审计表，异常退出无法告警");
    }
    init_logging(&cfg)?;

    let users = users_by_name(parse_users(&cfg.proxy_server.users));
    let rules = CompiledRules::new(parse_rules(&cfg.proxy_server.rules)?);
    let dns = if cfg.proxy_server.dns_domains.is_empty() {
        None
    } else {
        Some(Arc::new(DnsManager::new(parse_dns_groups(
            &cfg.proxy_server.dns_domains,
        )?)?))
    };

    // 事件子系统必须最先启动：TCP tunnel listener 也在下面 spawn，需要它。
    //
    // 审计表只记真实发生的事件（启动/停止），异常停机**不补写**：
    // 「最后一条生命周期事件是启动」本身即异常停机的判据，由查询方（告警/巡检）直接判定。
    // 这里只在 stderr 留一句提示，便于人工看容器日志时一眼认出。
    let prev_lifecycle = events::Events::last_system_event(&cfg.events.system.db_dir);
    let events = events::Events::start(&cfg.events);
    if let Some((ev, detail)) = prev_lifecycle {
        if ev == "启动" {
            tracing::warn!("上次运行未正常关闭（最后事件=启动，无对应停止: {detail}）");
        }
    }

    let mut tunnel_handles: std::collections::HashMap<String, TunnelHandle> =
        std::collections::HashMap::new();
    for spec in tunnel_specs(&cfg, &rules) {
        let key = spec.key.clone();
        let h = spawn_tunnel(spec, Arc::clone(&events));
        tunnel_handles.insert(key, h);
    }
    spawn_reverse_clients(&cfg, &rules);
    // 事件流定时快照：活跃连接、WS 连接、吞吐增量、失败计数。
    // 吞吐曲线直接用某个段里的 bytes/s，下游不用自己轮询算差分。
    if cfg.events.stream.enable {
        let ev = Arc::clone(&events);
        let secs = cfg.events.stream.interval_secs.max(5);
        tokio::spawn(async move {
            use std::sync::atomic::Ordering;
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // 跳过立刻触发的那一次
            let mut prev_in = 0u64;
            let mut prev_out = 0u64;
            loop {
                ticker.tick().await;
                let m = metrics();
                let (active, ws, total, ws_total, b_in, b_out, errs, rej, fb) = match m {
                    Some(m) => (
                        m.conns_active.load(Ordering::Relaxed),
                        m.ws_active.load(Ordering::Relaxed),
                        m.conns_total.load(Ordering::Relaxed),
                        m.ws_total.load(Ordering::Relaxed),
                        m.bytes_in.load(Ordering::Relaxed),
                        m.bytes_out.load(Ordering::Relaxed),
                        m.upstream_errors.load(Ordering::Relaxed),
                        m.conns_rejected.load(Ordering::Relaxed),
                        m.upstream_fallbacks.load(Ordering::Relaxed),
                    ),
                    None => (0, 0, 0, 0, 0, 0, 0, 0, 0),
                };
                let d_in = b_in.saturating_sub(prev_in);
                let d_out = b_out.saturating_sub(prev_out);
                prev_in = b_in;
                prev_out = b_out;
                ev.metric("stats.tick", || {
                    serde_json::json!({
                        "interval_secs": secs,
                        "active_conns": active,
                        "ws_conns": ws,
                        "conns_total": total,
                        "ws_total": ws_total,
                        "bytes_in": d_in,
                        "bytes_out": d_out,
                        "bytes_in_per_s": d_in / secs,
                        "bytes_out_per_s": d_out / secs,
                        "upstream_errors": errs,
                        "upstream_fallbacks": fb,
                        "conns_rejected": rej,
                    })
                });
            }
        });
    }

    let has_endpoint = !tunnel_handles.is_empty();

    let direct_policy = {
        let p = model::parse_direct_access_policy(
            &cfg.proxy_server.direct_access_mode,
            &cfg.proxy_server.direct_access_white_list,
            &cfg.proxy_server.direct_access_black_list,
        )?;
        if p.is_noop() { None } else { Some(Arc::new(p)) }
    };
    let inner = AppStateInner {
        config_path: CONFIG_PATH.to_string(),
        cfg: Arc::new(cfg.clone()),
        users: Arc::new(users),
        rules: Arc::new(rules),
        dns,
        stats: Arc::new(stats::DailyStats::default()),
        direct_policy,
        ws_proxy_rate_limiter: Arc::new(ws_rate_limit::WsProxyRateLimiter::new()),
        events: Arc::clone(&events),
        metrics: METRICS
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(metrics::Metrics::new(false))),
        tunnels: tunnel_handles,
        reverse_hub: Arc::new(reverse::ReverseHub::new()),
    };
    let state: AppState = Arc::new(RwLock::new(inner));

    let bind_address = cfg.proxy_server.bind_address.unwrap_or("0.0.0.0".to_string());
    // Optional TLS listener for Web UI + WS proxy (on a separate port).
    if cfg.proxy_server.tls_enable {
        if let (Some(cert), Some(key)) = (
            cfg.proxy_server.tls_cert_file.as_deref(),
            cfg.proxy_server.tls_key_file.as_deref(),
        ) {
            let tls_port = cfg
                .proxy_server
                .tls_bind_port
                .unwrap_or(cfg.proxy_server.bind_port.unwrap_or(1081).saturating_add(1));
            let tls_bind: SocketAddr = format!("{}:{}", bind_address, tls_port)
                .parse()
                .context("invalid tls bind address/port")?;
            let tls_listener = TcpListener::bind(tls_bind).await?;
            let tls_cfg = tls::load_rustls_config(cert, key)?;
            let acceptor = TlsAcceptor::from(tls_cfg);
            let st = state.clone();
            tokio::spawn(async move {
                tracing::info!(%tls_bind, "tls listening for /ui and /ws");
                loop {
                    let (tcp, addr) = match tls_listener.accept().await {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!("tls accept error: {e}");
                            continue;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let st2 = st.clone();
                    tokio::spawn(async move {
                        match acceptor.accept(tcp).await {
                            Ok(tls_stream) => {
                                let (cfg, users, rules, dns, stats, direct_policy) = {
                                    let g = st2.read().await;
                                    (
                                        g.cfg.clone(),
                                        g.users.clone(),
                                        g.rules.clone(),
                                        g.dns.clone(),
                                        g.stats.clone(),
                                        g.direct_policy.clone(),
                                    )
                                };
                                if let Err(e) = serve_http_tls(
                                    tls_stream, addr, st2, cfg, users, rules, dns, stats, direct_policy,
                                )
                                .await
                                {
                                    tracing::debug!(%addr, "tls http error: {e:#}");
                                }
                            }
                            Err(e) => tracing::debug!(%addr, "tls handshake error: {e}"),
                        }
                    });
                }
            });
        } else {
            tracing::warn!("tls_enable=true but tls_cert_file/tls_key_file not set; tls listener disabled");
        }
    }
    
    if !cfg.proxy_server.no_tls_enable && (cfg.proxy_server.http_proxy_enable
    || cfg.proxy_server.https_proxy_enable
    || cfg.proxy_server.socks5_proxy_enable) {
        tracing::warn!("no_tls_enable is false but http/https/socks5 dependency, update your config to enable no_tls_enable");
    }

    // no_tls_enable=true 时在 bind_port 上监听不安全的 TCP；否则仅靠 TLS 监听 / TCP tunnel 等，需阻塞 main 以免进程退出
    if cfg.proxy_server.no_tls_enable {
        let bind: SocketAddr = format!(
            "{}:{}",
            bind_address, cfg.proxy_server.bind_port.unwrap_or(1081) 
        )
        .parse()
        .context("invalid bind address/port")?;
        let listener = TcpListener::bind(bind).await?;
        // 启动横幅：代理面 / 管理面地址直接打到控制台，方便拷进客户端
        {
            let ws_p = cfg
                .proxy_server
                .ws_proxy
                .as_ref()
                .filter(|c| c.enable)
                .map(|c| c.path.as_str());
            let ui_p = cfg
                .proxy_server
                .web_ui
                .as_ref()
                .filter(|c| c.enable)
                .map(|c| c.path.as_str());
            let mut protos: Vec<&str> = Vec::new();
            if cfg.proxy_server.http_proxy_enable {
                protos.push("HTTP");
            }
            if cfg.proxy_server.https_proxy_enable {
                protos.push("HTTPS");
            }
            if cfg.proxy_server.socks5_proxy_enable {
                protos.push("SOCKS5");
            }
            eprintln!("──────────────────────────────────────────────────────────");
            eprintln!(
                " p-proxy {}   node={}",
                cfg.version.as_deref().unwrap_or("-"),
                cfg.proxy_server.node_name.as_deref().unwrap_or("-")
            );
            if !protos.is_empty() {
                eprintln!(" 代理面  {:<18} →  {}", protos.join("/"), bind);
            }
            if let Some(p) = ws_p {
                eprintln!(" 代理面  {:<18} →  ws://{}{}", "WS/WSS", bind, p);
            }
            if let Some(p) = ui_p {
                eprintln!(" 管理面  {:<18} →  http://{}{}", "Web UI", bind, p);
            }
            eprintln!("──────────────────────────────────────────────────────────");
        }
        tracing::info!(%bind, "listening");
        let conn_sem = make_conn_sem(cfg.proxy_server.max_conn);
        spawn_signal_tasks(state.clone());
        loop {
            let (stream, addr) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("accept error: {e}");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let permit = match acquire_conn(&conn_sem, &state, addr) {
                Some(p) => p,
                None => {
                    drop(stream);
                    continue;
                }
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(m) = crate::metrics() {
                    m.on_accept();
                }
                let r = handle_connection(stream, addr, st).await;
                if let Some(m) = crate::metrics() {
                    m.on_close();
                }
                if let Err(e) = r {
                    tracing::debug!(%addr, "conn error: {e:#}");
                }
            });
        }
    } else if has_endpoint {
        // 无明文监听时等待退出信号，避免 main 返回导致进程退出、spawn 的 TLS / TCP tunnel 等被杀死
        spawn_signal_tasks(state.clone());
        tokio::signal::ctrl_c().await.context("ctrl_c")?;
        let ev = { state.read().await.events.clone() };
        ev.shutdown();
        tracing::info!("shutting down");
    }
    Ok(())
}

/// 极简 URL 解码（只处理 %XX 与 +），够 token 用，不引入新依赖。
fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = (b[i + 1] as char).to_digit(16);
                let l = (b[i + 2] as char).to_digit(16);
                match (h, l) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// `/events` 事件流：WS 升级 + 订阅名额 + 单向下发。
/// 鉴权用 UI 同款 Basic，但要求 admin —— 事件里含客户端 IP、目标主机，属敏感面。
async fn serve_event_stream(
    req: Request<hyper::body::Incoming>,
    state: AppState,
    cfg: &config::Config,
    users: &std::collections::HashMap<String, model::User>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let sc = &cfg.events.stream;
    // 浏览器没法给 WS 带 Authorization，所以额外支持 ?token=user:pass
    let auth_owned = match req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        Some(h) => Some(h.to_string()),
        None => req.uri().query().and_then(|q| {
            let t = q
                .split('&')
                .find_map(|kv| kv.strip_prefix("token="))?
                .to_string();
            let pair = url_decode(&t);
            if pair.is_empty() {
                return None;
            }
            use base64::Engine as _;
            Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
            ))
        }),
    };
    let auth = auth_owned.as_deref();
    if !matches!(ui::current_ui_user(auth, users), Some(u) if u.is_admin) {
        return ws_server::plain_response(
            hyper::StatusCode::UNAUTHORIZED,
            "unauthorized: admin basic auth required",
        );
    }
    if !ws_server::is_ws_upgrade(&req) {
        return ws_server::plain_response(
            hyper::StatusCode::BAD_REQUEST,
            "websocket upgrade required",
        );
    }
    let ev = { state.read().await.events.clone() };
    // 名额先抢：超限直接 429，避免把慢客户端拖进来
    let Some(slot) = ev.subscribe_slot(sc.max_conns) else {
        return ws_server::plain_response(
            hyper::StatusCode::TOO_MANY_REQUESTS,
            "too many subscribers",
        );
    };
    let Some(rx) = ev.subscribe() else {
        return ws_server::plain_response(
            hyper::StatusCode::SERVICE_UNAVAILABLE,
            "event stream disabled",
        );
    };
    let (resp, ws) = match ws_server::websocket_upgrade(req) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("event stream upgrade failed: {e:#}");
            return ws_server::plain_response(hyper::StatusCode::BAD_REQUEST, "upgrade failed");
        }
    };
    // hello：把 node / 版本 / 启动时间 / boot_id / 当前状态一次性交底，
    // 这样晚到的订阅者不用等事件就能对上账；后续消息只带 boot_id。
    let boot_id = ev.boot_id();
    let hello = {
        let g = state.read().await;
        let mut tunnels: Vec<serde_json::Value> = Vec::new();
        for (k, h) in g.tunnels.iter() {
            let st = h
                .status
                .lock()
                .map(|s| s.clone())
                .unwrap_or(crate::TunnelStatus::Listening);
            let (status, error) = match st {
                crate::TunnelStatus::Listening => ("listening", String::new()),
                crate::TunnelStatus::Failed(e) => ("error", e),
            };
            tunnels.push(serde_json::json!({
                "key": k,
                "rule": h.spec.rule_name,
                "bind": h.spec.bind_addr.to_string(),
                "target": format!("{}:{}", h.spec.target_host, h.spec.target_port),
                "status": status,
                "error": error,
            }));
        }
        let (active, ws_conns) = match metrics() {
            Some(m) => (
                m.conns_active.load(std::sync::atomic::Ordering::Relaxed),
                m.ws_active.load(std::sync::atomic::Ordering::Relaxed),
            ),
            None => (0, 0),
        };
        let started_at = metrics().map(|m| m.start_unix()).unwrap_or(0);
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        serde_json::json!({
            "v": 1,
            "ts": events::now_ms(),
            "type": "hello",
            "event": "stream.open",
            "data": {
                "schema": 1,
                "node": node_name(),
                "ver": env!("CARGO_PKG_VERSION"),
                "boot_id": boot_id,
                "started_at": started_at,
                "uptime_secs": now_s.saturating_sub(started_at),
                "events": ["service.start", "service.stop", "config.reload",
                           "tunnel.up", "tunnel.fail", "stats.tick"],
                "state": {
                    "rules": cfg.proxy_server.rules.len(),
                    "tunnels": tunnels,
                    "active_conns": active,
                    "ws_conns": ws_conns,
                    "subscribers": ev.stream_subscribers(),
                },
            },
        })
        .to_string()
    };
    let ping_secs = sc.ping_secs.max(5);
    tokio::spawn(async move {
        let _slot = slot; // 任务结束（含 panic）自动归还名额
        if let Err(e) = pump_event_stream(ws, rx, ping_secs, hello).await {
            tracing::debug!("event stream closed: {e:#}");
        }
    });
    resp.map(|b| b.boxed())
}

/// 把广播频道泵到一条 WS 连接上。慢客户端只会收到 lagged 提示，不会反压主进程。
async fn pump_event_stream(
    ws: hyper_tungstenite::HyperWebsocket,
    mut rx: tokio::sync::broadcast::Receiver<std::sync::Arc<str>>,
    ping_secs: u64,
    hello: String,
) -> anyhow::Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use hyper_tungstenite::tungstenite::Message;

    let mut ws = ws.await?;
    // 首帧 hello 由调用方预先构造（含节点身份与当前状态快照）
    ws.send(Message::Text(hello.into())).await?;

    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(ping_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 半开连接（NAT 超时、WiFi 掉线）不会自己断开，会白占订阅名额：
    // 连续 3 个心跳周期没有任何上行帧就直接释放。
    let idle_limit = std::time::Duration::from_secs(ping_secs.saturating_mul(3).max(15));
    let mut last_seen = tokio::time::Instant::now();
    loop {
        tokio::select! {
            r = rx.recv() => match r {
                Ok(msg) => ws.send(Message::Text(msg.as_ref().into())).await?,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    let m = serde_json::json!({
                        "v": 1,
                        "ts": events::now_ms(),
                        "node": node_name(),
                        "ver": env!("CARGO_PKG_VERSION"),
                        "type": "lagged",
                        "event": "stream.lagged",
                        "data": { "dropped": n },
                    });
                    ws.send(Message::Text(serde_json::to_string(&m)?.into())).await?;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            _ = ticker.tick() => {
                if last_seen.elapsed() > idle_limit {
                    tracing::debug!("event stream idle timeout, closing");
                    break;
                }
                ws.send(Message::Ping(Default::default())).await?;
            }
            inc = ws.next() => match inc {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Ping(_))) | Some(Ok(Message::Text(_)))
                | Some(Ok(Message::Binary(_))) => {
                    last_seen = tokio::time::Instant::now();
                }
                Some(Err(e)) => return Err(e.into()),
                _ => {}
            },
        }
    }
    let _ = ws.close(None).await;
    Ok(())
}

fn init_logging(cfg: &config::Config) -> anyhow::Result<()> {
    let log_cfg = match &cfg.proxy_server.log {
        Some(l) if l.enable => l,
        _ => {
            tracing_subscriber::fmt()
                .with_env_filter("info")
                .with_target(false)
                .init();
            return Ok(());
        }
    };

    let level = log_cfg.level.clone();
    let filter = tracing_subscriber::EnvFilter::try_new(level).unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("info")
    });

    let log_path = std::path::Path::new(&log_cfg.path);
    let (dir, file) = match (log_path.parent(), log_path.file_name()) {
        (Some(d), Some(f)) => (d, f.to_string_lossy().to_string()),
        _ => (std::path::Path::new("."), "proxy.log".to_string()),
    };
    if !dir.as_os_str().is_empty() {
        let _ = std::fs::create_dir_all(dir);
    }

    // 日志滚动：never|minutely|hourly|daily（启动生效，热加载不可改）
    let rotation = match log_cfg
        .rolling
        .as_deref()
        .unwrap_or("never")
        .to_ascii_lowercase()
        .as_str()
    {
        "minutely" => tracing_appender::rolling::Rotation::MINUTELY,
        "hourly" => tracing_appender::rolling::Rotation::HOURLY,
        "daily" => tracing_appender::rolling::Rotation::DAILY,
        _ => tracing_appender::rolling::Rotation::NEVER,
    };
    let (prefix, suffix) = match file.rsplit_once('.') {
        Some((p, x)) if !p.is_empty() && !x.is_empty() => (p.to_string(), x.to_string()),
        _ => (file.clone(), String::new()),
    };
    let file_appender = {
        let mut b = tracing_appender::rolling::Builder::new()
            .rotation(rotation)
            .filename_prefix(prefix);
        if !suffix.is_empty() {
            b = b.filename_suffix(suffix);
        }
        if let Some(n) = log_cfg.max_files {
            if n > 0 {
                b = b.max_log_files(n);
            }
        }
        b.build(dir)?
    };
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);

    // Keep guard alive forever by leaking it. (Simple service-style process.)
    std::mem::forget(_guard);

    let fmt = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(non_blocking)
        .with_ansi(false)
        .with_target(false);

    if log_cfg.encoding.as_deref().unwrap_or("text") == "json" {
        fmt.json().init();
    } else {
        fmt.init();
    }
    Ok(())
}

/// 在 bind_addr 上监听，每接受一个连接则经 rule 代理连到 target，并双向转发。
async fn run_tcp_tunnel_listener(
    listener: TcpListener,
    bind_addr: SocketAddr,
    rule: model::Rule,
    target_host: String,
    target_port: u16,
    events: Arc<events::Events>,
) -> anyhow::Result<()> {
    tracing::info!(%bind_addr, "tcp tunnel listening");
    loop {
        let (mut client_stream, client_addr) = listener.accept().await?;
        let _ = client_stream.set_nodelay(true);
        let rule = rule.clone();
        let target_host = target_host.clone();
        let events = Arc::clone(&events);
        tokio::spawn(async move {
            let (srv_proto, upstream_desc) = proxy::describe_upstream(
                &rule.targets,
                &target_host,
                target_port,
            );
            let guard = events.conn(
                client_addr.ip(),
                crate::events::ClientProto::TcpTunnel,
                srv_proto,
                None,
                &rule.name,
                upstream_desc,
                &target_host,
                target_port,
            );
            let upstream_connect_timeout = crate::upstream_timeout();
            let connect_result = tokio::time::timeout(
                upstream_connect_timeout,
                proxy::connect_tcp_via_rule(&rule, &target_host, target_port, None),
            )
            .await;

            let remote = match connect_result {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%client_addr, "tcp tunnel upstream connect error: {e:#}");
                    if let Some(g) = guard {
                        g.finish(crate::events::Reason::UpstreamErr, 0, 0);
                    }
                    let _ = client_stream.shutdown().await;
                    return;
                }
                Err(_) => {
                    tracing::warn!(%client_addr, "tcp tunnel upstream connect timeout after {:?}", upstream_connect_timeout);
                    if let Some(g) = guard {
                        g.finish(crate::events::Reason::Timeout, 0, 0);
                    }
                    let _ = client_stream.shutdown().await;
                    return;
                }
            };

            match remote.run_tunnel(client_stream).await {
                Ok(()) => {
                    if let Some(g) = guard {
                        g.finish(crate::events::Reason::Normal, 0, 0);
                    }
                }
                Err(e) => {
                    if let Some(g) = guard {
                        g.finish(crate::events::Reason::UpstreamErr, 0, 0);
                    }
                    tracing::debug!(%client_addr, "tcp tunnel bridge error: {e:#}");
                }
            }
        });
    }
}

async fn handle_connection(stream: TcpStream, addr: SocketAddr, state: AppState) -> anyhow::Result<()> {
    let (cfg, users, rules, dns, stats, direct_policy, events) = {
        let g = state.read().await;
        (
            g.cfg.clone(),
            g.users.clone(),
            g.rules.clone(),
            g.dns.clone(),
            g.stats.clone(),
            g.direct_policy.clone(),
            g.events.clone(),
        )
    };
    // Peek first byte to detect SOCKS5.
    let mut buf = [0u8; 1];
    let n = stream.peek(&mut buf).await?;
    if n == 1 && buf[0] == 0x05 {
        if !cfg.proxy_server.socks5_proxy_enable {
            anyhow::bail!("socks5 disabled");
        }
        return socks5::handle_socks5(
            stream,
            addr,
            cfg.proxy_server.allow_anonymous,
            &users,
            rules.as_ref(),
            dns.as_deref(),
            Some(&stats),
            cfg.proxy_server.allow_direct_access,
            direct_policy.as_deref(),
            &events,
        )
        .await;
    }

    let ws_enabled = cfg.proxy_server.ws_proxy.as_ref().map_or(false, |c| c.enable);
    if !(cfg.proxy_server.http_proxy_enable || cfg.proxy_server.https_proxy_enable || ws_enabled) {
        anyhow::bail!("http/https proxy disabled");
    }

    serve_http(stream, addr, state, cfg, users, rules, dns, stats, direct_policy).await
}

async fn serve_http(
    stream: TcpStream,
    client_addr: SocketAddr,
    state: AppState,
    cfg: Arc<config::Config>,
    users: Arc<std::collections::HashMap<String, model::User>>,
    rules: Arc<CompiledRules>,
    dns: Option<Arc<DnsManager>>,
    stats: Arc<stats::DailyStats>,
    direct_policy: Option<Arc<model::DirectAccessPolicy>>,
) -> anyhow::Result<()> {
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let st = state.clone();
        let cfg = cfg.clone();
        let users = users.clone();
        let rules = rules.clone();
        let dns = dns.clone();
        let stats = stats.clone();
        let direct_policy = direct_policy.clone();
        async move { route_http(req, client_addr, st, cfg, users, rules, dns, stats, direct_policy).await }
    });

    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades()
        .await?;

    Ok(())
}

async fn serve_http_tls(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    client_addr: SocketAddr,
    state: AppState,
    cfg: Arc<config::Config>,
    users: Arc<std::collections::HashMap<String, model::User>>,
    rules: Arc<CompiledRules>,
    dns: Option<Arc<DnsManager>>,
    stats: Arc<stats::DailyStats>,
    direct_policy: Option<Arc<model::DirectAccessPolicy>>,
) -> anyhow::Result<()> {
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let st = state.clone();
        let cfg = cfg.clone();
        let users = users.clone();
        let rules = rules.clone();
        let dns = dns.clone();
        let stats = stats.clone();
        let direct_policy = direct_policy.clone();
        async move { route_http(req, client_addr, st, cfg, users, rules, dns, stats, direct_policy).await }
    });

    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades()
        .await?;
    Ok(())
}


async fn route_http(
    req: Request<hyper::body::Incoming>,
    client_addr: SocketAddr,
    state: AppState,
    cfg: Arc<config::Config>,
    users: Arc<std::collections::HashMap<String, model::User>>,
    rules: Arc<CompiledRules>,
    dns: Option<Arc<DnsManager>>,
    stats: Arc<stats::DailyStats>,
    direct_policy: Option<Arc<model::DirectAccessPolicy>>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, hyper::Error> {
    let path = req.uri().path().to_string();

    // 内置 /healthz 与 /metrics：启动期定死，运行期只读，热路径零分支成本可忽略。
    {
        if cfg.proxy_server.healthz_enable.unwrap_or(true) {
            let hz = cfg.proxy_server.healthz_path.as_deref().unwrap_or("/healthz");
            if path == hz {
                let node = cfg.proxy_server.node_name.as_deref().unwrap_or("unknown");
                let ver = cfg.version.as_deref().unwrap_or("");
                let metrics_on =
                    cfg.proxy_server.metrics_enable && cfg.proxy_server.prometheus_enable;
                let log_on = cfg
                    .proxy_server
                    .log
                    .as_ref()
                    .map(|l| l.enable)
                    .unwrap_or(false);
                let events_on = cfg.events.system.enable;
                return Ok(json_response(format!(
                    "{{\"status\":\"ok\",\"node\":\"{}\",\"version\":\"{}\",\"metrics\":\"{}\",\"log\":\"{}\",\"events\":\"{}\"}}",
                    node.replace('"', ""),
                    ver.replace('"', ""),
                    if metrics_on { "on" } else { "off" },
                    if log_on { "on" } else { "off" },
                    if events_on { "on" } else { "off" }
                )));
            }
        }
    // 实时事件流：唯一职责是把事件广播出去，告警判断交给外部订阅方。
    if cfg.events.stream.enable
        && req.uri().authority().is_none()
        && path == cfg.events.stream.path
    {
        return Ok(serve_event_stream(req, state, &cfg, &users).await);
    }

        if cfg.proxy_server.metrics_enable && cfg.proxy_server.prometheus_enable {
            let mp = cfg.proxy_server.metrics_path.as_deref().unwrap_or("/metrics");
            if path == mp {
                let body = {
                    let g = state.read().await;
                    g.metrics
                        .render(cfg.proxy_server.node_name.as_deref().unwrap_or("unknown"))
                };
                return Ok(text_response(body));
            }
        }
    }

    let events = {
        let g = state.read().await;
        g.events.clone()
    };
    let ws_cfg = cfg.proxy_server.ws_proxy.as_ref().filter(|c| c.enable);
    let ui_cfg = cfg.proxy_server.web_ui.as_ref().filter(|c| c.enable);

    if let Some(ws_cfg) = ws_cfg {
        if path == ws_cfg.path && ws_server::is_ws_upgrade(&req) {
            if !proxy::ws_proxy_token_ok(&req, &ws_cfg.token) {
                return Ok(ws_server::plain_response(
                    hyper::StatusCode::UNAUTHORIZED,
                    "invalid token",
                ));
            }
            if ws_cfg.rate_limit_per_minute > 0 {
                let limiter = {
                    let g = state.read().await;
                    g.ws_proxy_rate_limiter.clone()
                };
                if !limiter.try_allow(client_addr.ip(), ws_cfg.rate_limit_per_minute) {
                    tracing::warn!(%client_addr, "ws proxy rate limit exceeded");
                    return Ok(ws_server::plain_response(
                        hyper::StatusCode::TOO_MANY_REQUESTS,
                        "rate limit exceeded",
                    ));
                }
            }
            // 客户端必须声明协议版本：header `ws-proxy: <version>`，与本机一致才允许升级。
            // 不一致直接回 HTTP 错误给前端，不消耗 upgrade。
            let local_version = cfg.version.clone().unwrap_or_default();
            if local_version.is_empty() {
                tracing::warn!(%client_addr, "ws proxy rejected: server version not configured");
                return Ok(ws_server::plain_response(
                    hyper::StatusCode::INTERNAL_SERVER_ERROR,
                    "server version not configured",
                ));
            }
            let client_version = req
                .headers()
                .get("ws-proxy")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string());
            match client_version {
                None => {
                    tracing::warn!(%client_addr, "ws proxy rejected: missing ws-proxy header");
                    return Ok(ws_server::plain_response(
                        hyper::StatusCode::BAD_REQUEST,
                        "missing ws-proxy version header",
                    ));
                }
                Some(v) if v != local_version => {
                    tracing::warn!(%client_addr, client = %v, server = %local_version, "ws proxy rejected: version mismatch");
                    let msg = format!("version mismatch: server={local_version} client={v}");
                    return Ok(ws_server::plain_response(hyper::StatusCode::CONFLICT, &msg));
                }
                _ => {}
            }
            // 版本已一致：下游与上游（同为 pxy）可直接裸帧透传
            let same_protocol_downstream = true;
            let version_for_tunnel = cfg.version.clone();
            let cfg_in = cfg.clone();
            let rules_in = rules.clone();
            let dns_in = dns.clone();
            let direct_policy_in = direct_policy.clone();
            let events_in = events.clone();

            // Manual upgrade：拿到原始流，才能自己解析首帧、并支持同协议透传
            match ws_server::websocket_upgrade_manual(req) {
                Ok((resp, on_upgrade)) => {
                    tokio::spawn(async move {
                        if let Some(m) = metrics() {
                            m.on_ws_open();
                        }
                        let reject = |reason: String| {
                            tracing::warn!(%client_addr, "ws tunnel rejected: {reason}");
                            if let Some(m) = metrics() {
                                m.on_ws_close();
                            }
                        };
                        let upgraded = match on_upgrade.await {
                            Ok(u) => u,
                            Err(e) => {
                                tracing::warn!(%client_addr, "ws upgrade failed: {}", e);
                                return;
                            }
                        };
                        let mut stream = hyper_util::rt::TokioIo::new(upgraded);
                        // 首帧分流：0x01 正向代理 / 0x02 反向控制 / 0x03 反向数据
                        let first = match tokio::time::timeout(
                            std::time::Duration::from_secs(300),
                            ws_server::read_first_frame(&mut stream),
                        )
                        .await
                        {
                            Ok(Ok(f)) => f,
                            Ok(Err(e)) => {
                                reject(format!("bad first frame: {e:#}"));
                                return;
                            }
                            Err(_) => {
                                reject("first frame timeout".to_string());
                                return;
                            }
                        };
                        let proxy_target = match first {
                            ws_server::FirstFrame::Connect(t) => t,
                            ws_server::FirstFrame::Register(payload) => {
                                let hub = {
                                    let g = state.read().await;
                                    g.reverse_hub.clone()
                                };
                                let (r, w) = tokio::io::split(stream);
                                let shared: crate::reverse::SharedWriter = Arc::new(
                                    tokio::sync::Mutex::new(Box::new(w) as crate::reverse::BoxWriter),
                                );
                                let r: crate::reverse::BoxReader = Box::new(r);
                                if let Err(e) =
                                    crate::reverse::serve_register(hub, payload, r, shared).await
                                {
                                    tracing::warn!(%client_addr, "reverse control ended: {e:#}");
                                }
                                if let Some(m) = metrics() {
                                    m.on_ws_close();
                                }
                                return;
                            }
                            ws_server::FirstFrame::ReverseData { key, seq } => {
                                let hub = {
                                    let g = state.read().await;
                                    g.reverse_hub.clone()
                                };
                                if let Err(e) =
                                    crate::reverse::serve_reverse_data(hub, &key, seq, stream).await
                                {
                                    tracing::warn!(%client_addr, tunnel = %key, seq, "reverse data ended: {e:#}");
                                }
                                if let Some(m) = metrics() {
                                    m.on_ws_close();
                                }
                                return;
                            }
                        };
                        let (host, port) = match proxy_target.rsplit_once(':') {
                            Some((h, p)) => match p.parse::<u16>() {
                                Ok(port) if !h.is_empty() => (h.to_string(), port),
                                _ => {
                                    reject(format!("invalid target: {proxy_target}"));
                                    return;
                                }
                            },
                            None => {
                                reject(format!("invalid target: {proxy_target}"));
                                return;
                            }
                        };
                        // 先按规则匹配；命中则经代理转发，未命中再走本地直连并做直连/白名单校验
                        let mut ip = host.parse::<std::net::IpAddr>().ok();
                        let prefer = proxy::prefer_direct(
                            cfg_in.proxy_server.allow_direct_access,
                            direct_policy_in.as_deref(),
                            &host,
                            port,
                            &mut ip,
                            dns_in.as_deref(),
                        )
                        .await;
                        let mut chosen = if prefer {
                            None
                        } else {
                            rules_in.select_rule(&host, port, ip)
                        };
                        if chosen.is_none() && !prefer {
                            if let Some(ref d) = dns_in {
                                if let Ok(Some(resolved)) = d.resolve_ip(&host).await {
                                    tracing::debug!("resolve domain {} to ip {}", host, resolved);
                                    ip = Some(resolved);
                                    chosen = rules_in.select_rule(&host, port, Some(resolved));
                                    tracing::debug!("chosen rule: {:?}", chosen);
                                }
                            }
                        }
                        let chosen_rule = chosen.cloned();
                        if chosen_rule.is_none() {
                            if !cfg_in.proxy_server.allow_direct_access {
                                reject("direct access disabled by config".to_string());
                                return;
                            }
                            if !prefer {
                                if let Err(reason) = proxy::check_direct(
                                    direct_policy_in.as_deref(),
                                    &host,
                                    port,
                                    &mut ip,
                                    dns_in.as_deref(),
                                )
                                .await
                                {
                                    reject(reason.to_string());
                                    return;
                                }
                            }
                        }
                        let ws_rule_label = chosen_rule
                            .as_ref()
                            .map(|r| r.name.clone())
                            .unwrap_or_else(|| "direct".to_string());
                        let ws_target = chosen_rule.as_ref().map(|r| r.targets.clone());
                        let (ws_srv, ws_up) = proxy::describe_upstream(
                            ws_target.as_deref().unwrap_or(&[]),
                            &host,
                            port,
                        );
                        let ws_guard = events_in.conn(
                            client_addr.ip(),
                            crate::events::ClientProto::Ws,
                            ws_srv,
                            None,
                            &ws_rule_label,
                            ws_up,
                            &host,
                            port,
                        );
                        match ws_server::serve_ws_tunnel_via_rule_or_direct_with_upgraded(
                            stream,
                            client_addr,
                            host,
                            port,
                            proxy_target,
                            chosen_rule,
                            same_protocol_downstream,
                            version_for_tunnel,
                            ip,
                        )
                        .await
                        {
                            Ok(()) => {
                                if let Some(m) = metrics() {
                                    m.on_ws_close();
                                }
                                if let Some(g) = ws_guard {
                                    g.finish(crate::events::Reason::Normal, 0, 0);
                                }
                            }
                            Err(e) => {
                                if let Some(g) = ws_guard {
                                    g.finish(crate::events::Reason::UpstreamErr, 0, 0);
                                }
                                tracing::warn!(%client_addr, "ws tunnel error: {e:#}");
                            }
                        }
                    });
                    return Ok(resp.map(|b| b.boxed()));
                }
                Err(e) => {
                    tracing::debug!("ws upgrade error: {e:#}");
                    return Ok(ws_server::plain_response(
                        hyper::StatusCode::BAD_REQUEST,
                        "ws upgrade failed",
                    ));
                }
            }
        }
    }

    if let Some(ui_cfg) = ui_cfg {
        if req.uri().authority().is_none() && path.starts_with(&ui_cfg.path) {
            match ui::handle_ui(req, state, &cfg, rules.as_ref(), &users, dns.as_deref(), &stats).await
            {
                Ok(r) => return Ok(r),
                Err(e) => {
                    tracing::debug!("ui error: {e:#}");
                    return Ok(ws_server::plain_response(
                        hyper::StatusCode::INTERNAL_SERVER_ERROR,
                        "ui error",
                    ));
                }
            }
        }
    }

    match proxy::handle_http_request(
        req,
        client_addr,
        cfg.proxy_server.allow_anonymous,
        &users,
        rules.as_ref(),
        dns.as_deref(),
        Some(&stats),
        cfg.proxy_server.http_proxy_enable,
        cfg.proxy_server.https_proxy_enable,
        cfg.proxy_server.allow_direct_access,
        direct_policy.as_deref(),
        &events,
    )
    .await
    {
        Ok(r) => Ok(r),
        Err(e) => {
            tracing::debug!("proxy err: {e:#}");
            let msg = format!("proxy error: {e:#} [node: {}]", node_name());
            Ok(ws_server::plain_response(hyper::StatusCode::BAD_GATEWAY, &msg))
        }
    }
}


/// 把新配置应用到运行态：校验 ->（可选）原子落盘 -> swap -> 事件参数热更。
/// `persist=true` 用于 Web UI 保存；`persist=false` 用于 SIGHUP 重载（配置已在盘上，只应用不写盘）。

/// UI 保存落盘：只替换页面能改的键，其余字节原样保留（注释、未知键、键顺序都不动）。
fn persist_in_place(path: &str, merged: &config::Config) -> anyhow::Result<()> {
    let base = std::fs::read_to_string(path).unwrap_or_default();
    let doc = if base.trim().is_empty() {
        serde_yaml::to_string(merged)?
    } else {
        merge_managed_keys(&base, merged)?
    };
    let tmp = format!("{}.tmp.{}", path, std::process::id());
    std::fs::write(&tmp, doc)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// 页面可改（热生效）的键集合。冷字段一律不碰：文件里写了什么就留什么。
fn managed_proxy_keys(ps: &config::ProxyServerConfig) -> anyhow::Result<Vec<(&'static str, serde_yaml::Value)>> {
    Ok(vec![
        ("http_proxy_enable", serde_yaml::to_value(ps.http_proxy_enable)?),
        ("https_proxy_enable", serde_yaml::to_value(ps.https_proxy_enable)?),
        ("socks5_proxy_enable", serde_yaml::to_value(ps.socks5_proxy_enable)?),
        ("allow_anonymous", serde_yaml::to_value(ps.allow_anonymous)?),
        ("ws_proxy", serde_yaml::to_value(&ps.ws_proxy)?),
        ("web_ui", serde_yaml::to_value(&ps.web_ui)?),
        ("users", serde_yaml::to_value(&ps.users)?),
        ("rules", serde_yaml::to_value(&ps.rules)?),
        ("dns_domains", serde_yaml::to_value(&ps.dns_domains)?),
        ("allow_direct_access", serde_yaml::to_value(ps.allow_direct_access)?),
        ("direct_access_mode", serde_yaml::to_value(&ps.direct_access_mode)?),
        ("direct_access_white_list", serde_yaml::to_value(&ps.direct_access_white_list)?),
        ("direct_access_black_list", serde_yaml::to_value(&ps.direct_access_black_list)?),
    ])
}

fn ide(l: &str) -> usize {
    l.chars().take_while(|c| *c == ' ').count()
}

/// 找到顶层（相对 base_indent）键所在行号。
fn find_key(lines: &[String], base_indent: usize, key: &str) -> Option<usize> {
    for (i, l) in lines.iter().enumerate() {
        if ide(l) != base_indent {
            continue;
        }
        let t = l.trim_start();
        if let Some(rest) = t.strip_prefix(key) {
            if rest.starts_with(':') {
                return Some(i);
            }
        }
    }
    None
}

/// 键块结束位置：继续包含空行、更深缩进行、以及同缩进的 "- " 列表项。
fn block_end(lines: &[String], start: usize, base_indent: usize) -> usize {
    let mut i = start + 1;
    while i < lines.len() {
        let l = &lines[i];
        if l.trim().is_empty() {
            i += 1;
            continue;
        }
        let ind = ide(l);
        let is_item = l.trim_start().starts_with("- ");
        if ind > base_indent || (ind == base_indent && is_item) {
            i += 1;
        } else {
            break;
        }
    }
    while i > start + 1 && lines[i - 1].trim().is_empty() {
        i -= 1;
    }
    i
}

/// 渲染 `key: value` 文本块（序列列表项与父键同缩进，映射子键缩进 +2）。
fn render_key_block(indent: usize, key: &str, val: &serde_yaml::Value) -> anyhow::Result<String> {
    let pad = " ".repeat(indent);
    let body = serde_yaml::to_string(val)?;
    let trimmed = body.trim_end();
    if !trimmed.contains('\n') {
        // 标量 / 空列表 / 空映射：单行内联写法
        return Ok(format!("{pad}{key}: {trimmed}"));
    }
    let child = match val {
        serde_yaml::Value::Sequence(_) => indent,
        _ => indent + 2,
    };
    let mut out = format!("{pad}{key}:\n");
    for l in trimmed.lines() {
        out.push_str(&" ".repeat(child));
        out.push_str(l);
        out.push('\n');
    }
    Ok(out.trim_end_matches('\n').to_string())
}

fn merge_managed_keys(base: &str, merged: &config::Config) -> anyhow::Result<String> {
    let managed = managed_proxy_keys(&merged.proxy_server)?;
    let mut lines: Vec<String> = base.lines().map(|s| s.to_string()).collect();

    let Some(ps_idx) = find_key(&lines, 0, "proxy_server") else {
        // 结构不符（或文件是空壳）：退回整份序列化，保证能写出合法配置
        return Ok(serde_yaml::to_string(merged)?);
    };

    for (key, val) in managed {
        let rendered = render_key_block(2, key, &val)?;
        let new_lines: Vec<String> = rendered.lines().map(|s| s.to_string()).collect();
        match find_key(&lines, 2, key) {
            Some(idx) => {
                let end = block_end(&lines, idx, 2);
                lines.splice(idx..end, new_lines);
            }
            None => {
                // 文件里没有这个键：按邻居锚点插入（保持配置可读），没有锚点才追加到块尾
                let anchor = match key {
                    "direct_access_mode" | "direct_access_black_list" => "allow_direct_access",
                    _ => "",
                };
                let at = find_key(&lines, 2, anchor)
                    .map(|i| block_end(&lines, i, 2))
                    .unwrap_or_else(|| block_end(&lines, ps_idx, 0));
                lines.splice(at..at, new_lines);
            }
        }
    }

    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub(crate) async fn apply_runtime_config(
    state: &AppState,
    new_cfg: &config::Config,
    persist: bool,
) -> anyhow::Result<()> {
    let (path, base) = {
        let g = state.read().await;
        (g.config_path.clone(), g.cfg.clone())
    };

    // 冷字段（监听/TLS/日志/指标/限额/节点名）必须重启生效：检测到改动直接拒绝，绝不做半截应用。
    {
        let mut changed: Vec<&str> = Vec::new();
        let n = &new_cfg.proxy_server;
        let b = &base.proxy_server;
        if n.metrics_enable != b.metrics_enable { changed.push("metrics_enable"); }
        if n.prometheus_enable != b.prometheus_enable { changed.push("prometheus_enable"); }
        if n.metrics_path != b.metrics_path { changed.push("metrics_path"); }
        if n.healthz_enable != b.healthz_enable { changed.push("healthz_enable"); }
        if n.healthz_path != b.healthz_path { changed.push("healthz_path"); }
        if n.max_conn != b.max_conn { changed.push("max_conn"); }
        if n.node_name != b.node_name { changed.push("node_name"); }
        if n.upstream_timeout_ms != b.upstream_timeout_ms { changed.push("upstream_timeout_ms"); }
        if n.failover_switch_back_secs != b.failover_switch_back_secs { changed.push("failover_switch_back_secs"); }
        if n.log.as_ref().map(|l| (&l.enable, &l.level, &l.path, &l.encoding, &l.rolling, &l.max_files))
            != b.log.as_ref().map(|l| (&l.enable, &l.level, &l.path, &l.encoding, &l.rolling, &l.max_files)) {
            changed.push("log");
        }
        if !changed.is_empty() {
            anyhow::bail!(
                "以下配置为启动期配置，不支持热部署，请重启进程后生效: {}",
                changed.join(", ")
            );
        }
    }

    // 冷字段永远沿用运行中的值，UI 和 SIGHUP 都不能改。
    let mut merged = new_cfg.clone();
    merged.version = base.version.clone();
    merged.proxy_server.bind_address = base.proxy_server.bind_address.clone();
    merged.proxy_server.bind_port = base.proxy_server.bind_port;
    merged.proxy_server.no_tls_enable = base.proxy_server.no_tls_enable;
    merged.proxy_server.tls_enable = base.proxy_server.tls_enable;
    merged.proxy_server.tls_cert_file = base.proxy_server.tls_cert_file.clone();
    merged.proxy_server.tls_key_file = base.proxy_server.tls_key_file.clone();
    merged.proxy_server.tls_bind_port = base.proxy_server.tls_bind_port;
    merged.proxy_server.log = base.proxy_server.log.clone();

    // 先校验、后落盘：校验失败时磁盘和内存都不动（原子生效，绝无半截配置）。
    config::validate_config(&merged)?;
    let users = users_by_name(parse_users(&merged.proxy_server.users));
    let rules = parse_rules(&merged.proxy_server.rules)?;
    let compiled_new = CompiledRules::new(rules);
    let desired_tunnels = tunnel_specs(&merged, &compiled_new);

    let dns = if merged.proxy_server.dns_domains.is_empty() {
        None
    } else {
        Some(Arc::new(DnsManager::new(parse_dns_groups(
            &merged.proxy_server.dns_domains,
        )?)?))
    };
    let direct_policy = {
        let p = model::parse_direct_access_policy(
            &merged.proxy_server.direct_access_mode,
            &merged.proxy_server.direct_access_white_list,
            &merged.proxy_server.direct_access_black_list,
        )?;
        if p.is_noop() { None } else { Some(Arc::new(p)) }
    };

    if persist {
        // 落盘走“就地合并”：只替换页面能改的键，保留注释/未知键/键顺序，避免整份重写。
        persist_in_place(&path, &merged)?;
    }

    let events = {
        let mut g = state.write().await;
        g.cfg = Arc::new(merged.clone());
        g.users = Arc::new(users);
        g.rules = Arc::new(compiled_new);
        g.dns = dns;
        g.direct_policy = direct_policy;
        let events = g.events.clone();

        // 端口隧道热管理：端点未变的保留，删除的停掉，新增/变更的重新绑定。
        let desired: std::collections::HashMap<String, TunnelSpec> =
            desired_tunnels.into_iter().map(|s| (s.key.clone(), s)).collect();
        let old_keys: Vec<String> = g.tunnels.keys().cloned().collect();
        for k in old_keys {
            let keep = match (desired.get(&k), g.tunnels.get(&k)) {
                (Some(new_spec), Some(h)) => h.spec.same_endpoint(new_spec),
                _ => false,
            };
            if !keep {
                if let Some(h) = g.tunnels.remove(&k) {
                    if let Some(j) = &h.handle {
                        j.abort();
                    }
                    tracing::info!(tunnel = %k, "tcp tunnel stopped");
                }
            }
        }
        for (k, spec) in desired {
            if g.tunnels.contains_key(&k) {
                continue;
            }
            let h = spawn_tunnel(spec, Arc::clone(&events));
            g.tunnels.insert(k, h);
        }
        events
    };
    events.reconfigure(&merged.events);
    events.system(
        "配置加载",
        &format!("规则 {} 条已生效", merged.proxy_server.rules.len()),
    );
    Ok(())
}

fn spawn_signal_tasks(state: AppState) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        // SIGHUP：从磁盘重读配置，只应用不写盘；事件参数在批次边界切换。
        let st = state.clone();
        tokio::spawn(async move {
            let mut hup = match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("SIGHUP handler init failed: {e}");
                    return;
                }
            };
            loop {
                hup.recv().await;
                match load_config(CONFIG_PATH) {
                    Ok(new_cfg) => match apply_runtime_config(&st, &new_cfg, false).await {
                        Ok(()) => tracing::info!("config reloaded (SIGHUP)"),
                        Err(e) => tracing::warn!("SIGHUP reload rejected: {e:#}"),
                    },
                    Err(e) => tracing::warn!("SIGHUP reload: read config.yaml failed: {e:#}"),
                }
            }
        });

        // SIGTERM / Ctrl+C：先把事件队列冲干净再退出。
        let st2 = state.clone();
        tokio::spawn(async move {
            let mut term = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("SIGTERM handler init failed: {e}");
                    return;
                }
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            tracing::info!("shutdown signal received");
            let ev = { st2.read().await.events.clone() };
            ev.system("停止", "shutdown signal received");
            ev.shutdown();
            std::process::exit(0);
        });
    }

    #[cfg(not(unix))]
    {
        let st = state.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let ev = { st.read().await.events.clone() };
                ev.system("停止", "ctrl_c");
                ev.shutdown();
                std::process::exit(0);
            }
        });
    }
}

/// max_conn > 0 时构造全局连接信号量；0 表示不限制。
fn make_conn_sem(max_conn: usize) -> Option<Arc<tokio::sync::Semaphore>> {
    if max_conn == 0 {
        None
    } else {
        Some(Arc::new(tokio::sync::Semaphore::new(max_conn)))
    }
}

/// 尝试获取一个连接许可；返回 None 表示超过 max_conn，调用方应直接关闭连接。
fn acquire_conn(
    sem: &Option<Arc<tokio::sync::Semaphore>>,
    state: &AppState,
    addr: SocketAddr,
) -> Option<Option<tokio::sync::OwnedSemaphorePermit>> {
    match sem {
        None => Some(None),
        Some(s) => match Arc::clone(s).try_acquire_owned() {
            Ok(p) => Some(Some(p)),
            Err(_) => {
                if let Ok(g) = state.try_read() {
                    g.metrics.on_reject();
                }
                tracing::warn!(%addr, "max_conn reached, reject connection");
                None
            }
        },
    }
}

fn text_response(body: String) -> Response<BoxBody<Bytes, Infallible>> {
    let full = http_body_util::Full::new(Bytes::from(body));
    Response::builder()
        .status(hyper::StatusCode::OK)
        .header(
            hyper::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(full.map_err(|e| match e {}).boxed())
        .unwrap()
}

fn json_response(body: String) -> Response<BoxBody<Bytes, Infallible>> {
    let full = http_body_util::Full::new(Bytes::from(body));
    Response::builder()
        .status(hyper::StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(full.map_err(|e| match e {}).boxed())
        .unwrap()
}
