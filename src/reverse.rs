//! 反向隧道：连接方（A）声明开放端口，被连方（B）落地监听、收到连接后通知 A 回连。
//!
//! 控制面：A 建一条常驻 ws，首帧 `0x02 | ulen(u16 BE) | JSON 声明`；
//!         B 按声明在本地 bind `registry`，收到连接就向这条 ws 推文本帧 `NEWCONNECT <name> <seq>`。
//! 数据面：A 收到通知后新建一条 ws，首帧 `0x03 | ulen(u16 BE) | "node/name#seq"`，
//!         B 取出挂起的连接与这条 ws 直接 relay（复用 raw ws tunnel 的帧语义，不做多路复用）。

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

pub type BoxReader = Box<dyn AsyncRead + Unpin + Send>;
pub type BoxWriter = Box<dyn AsyncWrite + Unpin + Send>;
pub type SharedWriter = Arc<Mutex<BoxWriter>>;

/// 首帧 magic：注册控制连接
pub const MAGIC_REGISTER: u8 = 0x02;
/// 首帧 magic：反向数据连接
pub const MAGIC_REVERSE_DATA: u8 = 0x03;

/// 挂起连接等待 A 回连的最长时间，超时丢弃，避免 socket 泄漏。
const PENDING_TTL: Duration = Duration::from_secs(60);

fn default_tcp() -> String {
    "tcp".to_string()
}

/// A 侧声明的一个开放端口。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelDecl {
    /// 隧道名，同一 node 内唯一
    pub name: String,
    /// A 本地要暴露的服务地址，如 127.0.0.1:2222
    pub target: String,
    /// B 上要监听的地址，如 0.0.0.0:30023
    pub registry: String,
    #[serde(default = "default_tcp", rename = "type")]
    pub kind: String,
}

impl TunnelDecl {
    /// 复合键：node/name，避免不同客户端声明同名隧道互相覆盖。
    pub fn key(&self, node: &str) -> String {
        if node.is_empty() {
            self.name.clone()
        } else {
            format!("{node}/{}", self.name)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterPayload {
    #[serde(default)]
    pub node: String,
    pub tunnels: Vec<TunnelDecl>,
}

/// B 侧一条被声明隧道的运行态。
pub struct TunnelRuntime {
    pub key: String,
    pub decl: TunnelDecl,
    /// 当前在线控制连接；None 表示 A 未连上，此时收到的连接直接丢弃。
    pub control: StdMutex<Option<SharedWriter>>,
    /// seq → 已 accept、等待 A 回连的 socket
    pub pending: StdMutex<HashMap<u64, (TcpStream, Instant)>>,
    pub next_seq: AtomicU64,
}

/// B 侧全局注册表。
#[derive(Default)]
pub struct ReverseHub {
    tunnels: StdMutex<HashMap<String, Arc<TunnelRuntime>>>,
}

impl ReverseHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<Arc<TunnelRuntime>> {
        self.tunnels.lock().unwrap().get(key).cloned()
    }

    /// 首次声明时启动 registry 监听；已存在则复用（registry 地址变了不会重绑，需重启）。
    pub async fn upsert(&self, key: String, decl: TunnelDecl) -> Result<Arc<TunnelRuntime>> {
        if let Some(rt) = self.get(&key) {
            return Ok(rt);
        }
        let addr: SocketAddr = decl
            .registry
            .parse()
            .with_context(|| format!("invalid registry address {}", decl.registry))?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind registry {addr} for {}", decl.name))?;
        let rt = Arc::new(TunnelRuntime {
            key: key.clone(),
            decl,
            control: StdMutex::new(None),
            pending: StdMutex::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
        });
        self.tunnels.lock().unwrap().insert(key, Arc::clone(&rt));
        let bg = Arc::clone(&rt);
        tokio::spawn(async move { run_registry(listener, bg).await });
        Ok(rt)
    }
}

/// B 侧监听循环：accept 后挂进 pending，并通知 A 来取。
async fn run_registry(listener: TcpListener, rt: Arc<TunnelRuntime>) {
    tracing::info!(tunnel = %rt.key, registry = %rt.decl.registry, target = %rt.decl.target, "reverse: registry listening");
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                let _ = tcp.set_nodelay(true);
                let seq = rt.next_seq.fetch_add(1, Ordering::Relaxed);
                {
                    let mut p = rt.pending.lock().unwrap();
                    p.retain(|_, (_, at)| at.elapsed() < PENDING_TTL);
                    p.insert(seq, (tcp, Instant::now()));
                }
                let msg = format!("NEWCONNECT {} {}", rt.decl.name, seq);
                let ctrl = rt.control.lock().unwrap().clone();
                match ctrl {
                    Some(w) => {
                        let mut g = w.lock().await;
                        if let Err(e) =
                            crate::ws_upstream_raw::write_ws_text(&mut *g, msg.as_bytes()).await
                        {
                            tracing::warn!(tunnel = %rt.key, %peer, "reverse: notify newconnect failed: {e}");
                            rt.pending.lock().unwrap().remove(&seq);
                        } else {
                            tracing::debug!(tunnel = %rt.key, %peer, seq, "reverse: notified newconnect");
                        }
                    }
                    None => {
                        tracing::warn!(tunnel = %rt.key, %peer, "reverse: controller offline, drop incoming");
                        rt.pending.lock().unwrap().remove(&seq);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(tunnel = %rt.key, "reverse: registry accept error: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// B 侧：处理注册控制连接（首帧已解析）。返回时表示控制连接断开。
pub async fn serve_register(
    hub: Arc<ReverseHub>,
    payload: RegisterPayload,
    mut down_r: BoxReader,
    down_w: SharedWriter,
) -> Result<()> {
    let mut owned: Vec<Arc<TunnelRuntime>> = Vec::new();
    for decl in payload.tunnels {
        if decl.kind != "tcp" {
            tracing::warn!(tunnel = %decl.name, kind = %decl.kind, "reverse: only tcp is supported, skip");
            continue;
        }
        let key = decl.key(&payload.node);
        match hub.upsert(key.clone(), decl).await {
            Ok(rt) => {
                *rt.control.lock().unwrap() = Some(Arc::clone(&down_w));
                tracing::info!(tunnel = %key, registry = %rt.decl.registry, target = %rt.decl.target, "reverse: tunnel declared");
                owned.push(rt);
            }
            Err(e) => tracing::warn!("reverse: declare {key} failed: {e:#}"),
        }
    }
    if owned.is_empty() {
        anyhow::bail!("reverse: no valid tunnel declared");
    }

    // 控制连接只承载心跳与断线检测，数据全走独立 ws。
    let mut last_ping = Instant::now();
    loop {
        let read = tokio::time::timeout(Duration::from_secs(60), crate::ws_upstream_raw::read_ws_frame_payload(&mut down_r)).await;
        match read {
            Ok(Ok(Some(crate::ws_upstream_raw::WsFrameResult::Text(t)))) => {
                if t == b"PING" {
                    let mut g = down_w.lock().await;
                    let _ = crate::ws_upstream_raw::write_ws_text(&mut *g, b"PONG").await;
                }
            }
            Ok(Ok(Some(crate::ws_upstream_raw::WsFrameResult::Ping(p)))) => {
                let mut g = down_w.lock().await;
                let _ = crate::ws_upstream_raw::write_ws_pong(&mut *g, &p).await;
            }
            Ok(Ok(Some(_))) => {}
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => {
                // 超时：若对端长时间静默则主动探活，连续无响应在下一次读完退出
                if last_ping.elapsed() > Duration::from_secs(90) {
                    tracing::warn!("reverse: control idle too long, closing");
                    break;
                }
                let mut g = down_w.lock().await;
                if crate::ws_upstream_raw::write_ws_text(&mut *g, b"PING").await.is_err() {
                    break;
                }
                last_ping = Instant::now();
            }
        }
    }

    // 摘掉自己的 control，避免后续连接投递到死连接。
    for rt in owned {
        let mut c = rt.control.lock().unwrap();
        if let Some(cur) = c.as_ref() {
            if Arc::ptr_eq(cur, &down_w) {
                *c = None;
                tracing::info!(tunnel = %rt.key, "reverse: controller disconnected");
            }
        }
    }
    Ok(())
}

/// B 侧：处理反向数据连接（首帧已解析），取出挂起 socket 直接 relay。
pub async fn serve_reverse_data(
    hub: Arc<ReverseHub>,
    key: &str,
    seq: u64,
    down_stream: hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>,
) -> Result<()> {
    let rt = hub
        .get(key)
        .ok_or_else(|| anyhow::anyhow!("unknown reverse tunnel {key}"))?;
    let (tcp, _) = rt
        .pending
        .lock()
        .unwrap()
        .remove(&seq)
        .ok_or_else(|| anyhow::anyhow!("no pending connection for {key}#{seq}"))?;
    tracing::debug!(tunnel = %key, seq, "reverse: data channel paired");
    crate::ws_server::serve_raw_ws_tunnel_with_tcp(down_stream, tcp).await
}

// ───────────────────────── 客户端（A）侧 ─────────────────────────

/// A 侧一条 rule 的反向隧道配置。
#[derive(Clone)]
pub struct ReverseClientConfig {
    pub rule_name: String,
    pub url_template: String,
    pub headers: std::collections::BTreeMap<String, String>,
    pub wss_ech: Option<crate::model::WssEchSettings>,
    pub version: Option<String>,
    pub node: String,
    pub decls: Vec<TunnelDecl>,
}

/// A 侧常驻任务：维持控制连接，收到 NEWCONNECT 就开数据连接。永不返回。
pub async fn run_client(cfg: ReverseClientConfig) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match control_session(&cfg).await {
            Ok(()) => {
                tracing::warn!(rule = %cfg.rule_name, "reverse: control closed, reconnecting");
                backoff = Duration::from_secs(1);
            }
            Err(e) => {
                tracing::warn!(rule = %cfg.rule_name, "reverse: control error: {e:#}");
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn control_session(cfg: &ReverseClientConfig) -> Result<()> {
    let (mut r, mut w, legacy) = crate::proxy::connect_ws_upstream_raw(
        "",
        &cfg.url_template,
        &cfg.headers,
        cfg.wss_ech.as_ref(),
        cfg.version.as_deref(),
    )
    .await
    .context("connect reverse control ws")?;
    if legacy {
        anyhow::bail!("legacy URL protocol does not support reverse tunnels");
    }
    let payload = RegisterPayload {
        node: cfg.node.clone(),
        tunnels: cfg.decls.clone(),
    };
    let body = serde_json::to_vec(&payload)?;
    crate::ws_upstream_raw::write_ws_binary_masked_zero(&mut w, &frame(MAGIC_REGISTER, &body))
        .await
        .context("send reverse register frame")?;
    tracing::info!(
        rule = %cfg.rule_name,
        tunnels = cfg.decls.len(),
        "reverse: control established"
    );

    loop {
        match crate::ws_upstream_raw::read_ws_frame_payload(&mut r).await? {
            None | Some(crate::ws_upstream_raw::WsFrameResult::Close) => return Ok(()),
            Some(crate::ws_upstream_raw::WsFrameResult::Text(t)) => {
                let s = String::from_utf8_lossy(&t);
                if let Some(rest) = s.strip_prefix("NEWCONNECT ") {
                    let Some((name, seq)) = rest.rsplit_once(' ') else {
                        tracing::warn!("reverse: bad NEWCONNECT payload {s}");
                        continue;
                    };
                    let Ok(seq) = seq.trim().parse::<u64>() else {
                        tracing::warn!("reverse: bad seq in {s}");
                        continue;
                    };
                    let cfg = cfg.clone();
                    let name = name.trim().to_string();
                    tokio::spawn(async move {
                        if let Err(e) = data_channel(&cfg, &name, seq).await {
                            tracing::warn!(tunnel = %name, seq, "reverse: data channel failed: {e:#}");
                        }
                    });
                } else if s == "PING" {
                    crate::ws_upstream_raw::write_ws_text(&mut w, b"PONG").await?;
                }
            }
            Some(crate::ws_upstream_raw::WsFrameResult::Ping(p)) => {
                crate::ws_upstream_raw::write_ws_pong(&mut w, &p).await?;
            }
            Some(_) => {}
        }
    }
}

async fn data_channel(cfg: &ReverseClientConfig, name: &str, seq: u64) -> Result<()> {
    let decl = cfg
        .decls
        .iter()
        .find(|d| d.name == name)
        .ok_or_else(|| anyhow::anyhow!("unknown tunnel {name}"))?
        .clone();
    let (r, mut w, legacy) = crate::proxy::connect_ws_upstream_raw(
        "",
        &cfg.url_template,
        &cfg.headers,
        cfg.wss_ech.as_ref(),
        cfg.version.as_deref(),
    )
    .await
    .context("connect reverse data ws")?;
    if legacy {
        anyhow::bail!("legacy URL protocol does not support reverse tunnels");
    }
    let body = format!("{}#{seq}", decl.key(&cfg.node));
    crate::ws_upstream_raw::write_ws_binary_masked_zero(&mut w, &frame(MAGIC_REVERSE_DATA, body.as_bytes()))
        .await
        .context("send reverse data frame")?;
    let target = decl.target.clone();
    // target 支持 exec:<命令>：对端不需要任何现成服务，本机 forkpty 起一个进程即可
    if let Some(cmd) = crate::exec_tunnel::parse_target(&target) {
        let pty = crate::exec_tunnel::PtyProcess::spawn(cmd)
            .with_context(|| format!("spawn pty for {cmd}"))?;
        tracing::debug!(tunnel = %name, seq, cmd, "reverse: data channel open (exec)");
        return crate::ws_server::serve_raw_ws_tunnel_generic(r, w, pty).await;
    }
    let tcp = TcpStream::connect(&target)
        .await
        .with_context(|| format!("connect local target {target}"))?;
    tracing::debug!(tunnel = %name, seq, target = %target, "reverse: data channel open");
    crate::ws_server::serve_raw_ws_tunnel_generic(r, w, tcp).await
}

/// `magic | len(u16 BE) | body`
pub fn frame(magic: u8, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(3 + body.len());
    f.push(magic);
    f.extend_from_slice(&(body.len() as u16).to_be_bytes());
    f.extend_from_slice(body);
    f
}
