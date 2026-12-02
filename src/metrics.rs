//! 轻量指标：纯原子计数，仅在 metrics_enable=true 时累加；热路径无锁无分配。
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Metrics {
    /// 启动时定死，运行期只读一个 bool，可忽略成本。
    pub enabled: bool,
    start_unix: u64,
    pub conns_total: AtomicU64,
    pub conns_active: AtomicI64,
    pub conns_rejected: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub auth_failures: AtomicU64,
    /// 上游降级发生次数（优选失败、切到备选）。
    pub upstream_fallbacks: AtomicU64,
    /// 当前活跃的 WS 隧道连接数（客户端 <-> 本机 <-> 上游）。
    pub ws_active: AtomicI64,
    /// WS 连接累计数。
    pub ws_total: AtomicU64,
}

impl Metrics {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            start_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            conns_total: AtomicU64::new(0),
            conns_active: AtomicI64::new(0),
            conns_rejected: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            upstream_fallbacks: AtomicU64::new(0),
            ws_active: AtomicI64::new(0),
            ws_total: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn on_ws_open(&self) {
        if !self.enabled {
            return;
        }
        self.ws_total.fetch_add(1, Ordering::Relaxed);
        self.ws_active.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_ws_close(&self) {
        if !self.enabled {
            return;
        }
        self.ws_active.fetch_sub(1, Ordering::Relaxed);
    }

    /// 启动时刻（unix 秒），供 UI 计算运行时长。
    pub fn start_unix(&self) -> u64 {
        self.start_unix
    }

    #[inline]
    pub fn on_accept(&self) {
        if !self.enabled {
            return;
        }
        self.conns_total.fetch_add(1, Ordering::Relaxed);
        self.conns_active.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_close(&self) {
        if !self.enabled {
            return;
        }
        self.conns_active.fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_reject(&self) {
        if !self.enabled {
            return;
        }
        self.conns_rejected.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_bytes(&self, up: u64, down: u64) {
        if !self.enabled {
            return;
        }
        self.bytes_in.fetch_add(up, Ordering::Relaxed);
        self.bytes_out.fetch_add(down, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_upstream_err(&self) {
        if !self.enabled {
            return;
        }
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_upstream_fallback(&self) {
        if !self.enabled {
            return;
        }
        self.upstream_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_auth_fail(&self) {
        if !self.enabled {
            return;
        }
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Prometheus text exposition format。
    pub fn render(&self, node: &str) -> String {
        let node = node.replace('\\', "").replace('"', "");
        let mut s = String::with_capacity(1024);
        s.push_str("# HELP pproxy_up 进程存活 1\n# TYPE pproxy_up gauge\n");
        s.push_str(&format!("pproxy_up{{node=\"{node}\"}} 1\n"));
        s.push_str("# HELP pproxy_start_time_seconds 启动 unix 时间戳\n# TYPE pproxy_start_time_seconds gauge\n");
        s.push_str(&format!(
            "pproxy_start_time_seconds{{node=\"{node}\"}} {}\n",
            self.start_unix
        ));
        s.push_str("# HELP pproxy_connections_total 累计接入连接数\n# TYPE pproxy_connections_total counter\n");
        s.push_str(&format!(
            "pproxy_connections_total{{node=\"{node}\"}} {}\n",
            self.conns_total.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_connections_active 当前活跃连接数\n# TYPE pproxy_connections_active gauge\n");
        s.push_str(&format!(
            "pproxy_connections_active{{node=\"{node}\"}} {}\n",
            self.conns_active.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_connections_rejected_total 因 max_conn 拒绝的连接数\n# TYPE pproxy_connections_rejected_total counter\n");
        s.push_str(&format!(
            "pproxy_connections_rejected_total{{node=\"{node}\"}} {}\n",
            self.conns_rejected.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_bytes_in_total 上行字节\n# TYPE pproxy_bytes_in_total counter\n");
        s.push_str(&format!(
            "pproxy_bytes_in_total{{node=\"{node}\"}} {}\n",
            self.bytes_in.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_bytes_out_total 下行字节\n# TYPE pproxy_bytes_out_total counter\n");
        s.push_str(&format!(
            "pproxy_bytes_out_total{{node=\"{node}\"}} {}\n",
            self.bytes_out.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_upstream_errors_total 上游连接错误数\n# TYPE pproxy_upstream_errors_total counter\n");
        s.push_str(&format!(
            "pproxy_upstream_errors_total{{node=\"{node}\"}} {}\n",
            self.upstream_errors.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_upstream_fallback_total 上游降级次数（优选失败切备选）\n# TYPE pproxy_upstream_fallback_total counter\n");
        s.push_str(&format!(
            "pproxy_upstream_fallback_total{{node=\"{node}\"}} {}\n",
            self.upstream_fallbacks.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP pproxy_auth_failures_total 鉴权失败数\n# TYPE pproxy_auth_failures_total counter\n");
        s.push_str(&format!(
            "pproxy_auth_failures_total{{node=\"{node}\"}} {}\n",
            self.auth_failures.load(Ordering::Relaxed)
        ));
        s
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new(false)
    }
}
