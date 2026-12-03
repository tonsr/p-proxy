//! WSS 上游预热池。
//!
//! 目的：把 TCP + TLS + HTTP upgrade（约 3 个 RTT，外加 X25519/软 AES 的 CPU 开销）
//! 提前付掉，CONNECT 到来时只发一帧首帧就能用。
//!
//! 取舍（刻意保持简单）：
//! - 池内连接**不发心跳**，靠 25s 短寿命规避 CF 边缘的空闲回收（实测 70s 仍活，留足余量）
//! - 一条 ws = 一个目标，CONNECT 之后不可复用，所以"回收"= 丢弃 + 补建，不是归还
//! - 任何异常都返回 None，调用方现场建连，池化失败不影响可用性
//! - 模板里含 `{domain}` 的旧协议无法预热，直接跳过

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use crate::model::WssEchSettings;
use crate::proxy::{WsRemoteReader, WsRemoteWriter};

/// 池内连接最长闲置时间。必须明显小于 CF 边缘空闲回收窗口。
const MAX_IDLE: Duration = Duration::from_secs(25);
/// 预热目标条数：对齐浏览器同域并发上限 6。
const DEFAULT_TARGET: usize = 6;

struct IdleConn {
    at: Instant,
    r: WsRemoteReader,
    w: WsRemoteWriter,
}

pub struct WsPool {
    url_template: String,
    headers: BTreeMap<String, String>,
    wss_ech: Option<WssEchSettings>,
    version: Option<String>,
    idle: tokio::sync::Mutex<VecDeque<IdleConn>>,
    maintaining: AtomicBool,
    target: usize,
}

static POOLS: OnceLock<StdMutex<std::collections::HashMap<String, Arc<WsPool>>>> = OnceLock::new();

fn pool_key(url_template: &str, version: Option<&str>) -> String {
    format!("{}|{}", url_template, version.unwrap_or(""))
}

/// 取该模板对应的池；不存在则创建并立即开始预热。
pub fn get_pool(
    url_template: &str,
    headers: &BTreeMap<String, String>,
    wss_ech: Option<&WssEchSettings>,
    version: Option<&str>,
) -> Arc<WsPool> {
    let key = pool_key(url_template, version);
    let map = POOLS.get_or_init(|| StdMutex::new(std::collections::HashMap::new()));
    if let Some(p) = map.lock().unwrap().get(&key) {
        return Arc::clone(p);
    }
    let p = Arc::new(WsPool {
        url_template: url_template.to_string(),
        headers: headers.clone(),
        wss_ech: wss_ech.cloned(),
        version: version.map(|s| s.to_string()),
        idle: tokio::sync::Mutex::new(VecDeque::new()),
        maintaining: AtomicBool::new(false),
        target: DEFAULT_TARGET,
    });
    map.lock().unwrap().insert(key, Arc::clone(&p));
    p.ensure_filled();
    p
}

impl WsPool {
    /// 取一条新鲜连接并就地发出首帧。命中失败返回 None，由调用方现场建连。
    pub async fn take(&self, dest: &str) -> Option<(WsRemoteReader, WsRemoteWriter)> {
        for _ in 0..self.target {
            let item = { self.idle.lock().await.pop_front() };
            let Some(i) = item else { return None };
            if i.at.elapsed() > MAX_IDLE {
                // 太老，可能已被 CF 回收，丢弃
                continue;
            }
            let IdleConn { r, mut w, .. } = i;
            let frame = crate::ws_upstream_raw::build_connect_frame(dest);
            match crate::ws_upstream_raw::write_ws_binary_masked_zero(&mut *w, &frame).await {
                Ok(()) => return Some((r, w)),
                Err(_) => continue,
            }
        }
        None
    }

    /// 后台把池补到目标条数（串行建连，同一时刻只允许一个维护者）。
    pub fn ensure_filled(self: &Arc<Self>) {
        if self.maintaining.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let n = me.idle.lock().await.len();
                if n >= me.target {
                    break;
                }
                match crate::proxy::connect_ws_upstream_raw(
                    "",
                    &me.url_template,
                    &me.headers,
                    me.wss_ech.as_ref(),
                    me.version.as_deref(),
                )
                .await
                {
                    Ok((r, w, _legacy)) => {
                        let mut q = me.idle.lock().await;
                        if q.len() < me.target {
                            q.push_back(IdleConn {
                                at: Instant::now(),
                                r,
                                w,
                            });
                        }
                    }
                    Err(e) => {
                        tracing::debug!(err = %e, "ws pool: 预热建连失败，暂停本轮");
                        break;
                    }
                }
            }
            me.maintaining.store(false, Ordering::Release);
        });
    }

    pub async fn stats(&self) -> (usize, usize) {
        (self.idle.lock().await.len(), self.target)
    }
}
