use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    /// 版本号，用于 ws-proxy 同协议透传：握手头 ws-proxy 与此一致时做底层流 relay。格式建议 年月日时分 如 202603161336。
    #[serde(default)]
    pub version: Option<String>,
    pub proxy_server: ProxyServerConfig,
    /// 事件记录配置。缺省时使用默认值（系统事件开启、客户端事件关闭）。
    #[serde(default)]
    pub events: EventsConfig,
}

/// 事件记录总配置。重启才生效的字段只有 `db_dir`（换目录需重启，避免运行中迁移文件）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EventsConfig {
    #[serde(default)]
    pub system: SystemEventsConfig,
    #[serde(default)]
    pub client: ClientEventsConfig,
    /// 实时事件流（WebSocket 广播）。只负责把事件推出去，要不要告警由订阅方决定。
    #[serde(default)]
    pub stream: EventsStreamConfig,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            system: SystemEventsConfig::default(),
            client: ClientEventsConfig::default(),
            stream: EventsStreamConfig::default(),
        }
    }
}

/// 实时事件流：单向下发，无订阅者时事件直接丢弃（不做回放、不落盘）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EventsStreamConfig {
    #[serde(default)]
    pub enable: bool,
    /// HTTP 路径，需 WS 升级访问。默认 /events。
    #[serde(default = "default_stream_path")]
    pub path: String,
    /// 同时在线订阅数上限，超出直接 429。
    #[serde(default = "default_stream_max_conns")]
    pub max_conns: usize,
    /// 每个订阅者的环形缓冲深度；跟不上就丢最旧的并下发 lagged 提示。
    #[serde(default = "default_stream_queue")]
    pub queue: usize,
    /// 心跳间隔（秒）。
    #[serde(default = "default_stream_ping")]
    pub ping_secs: u64,
    /// 定期指标上报间隔（秒）：活跃连接、吞吐增量、失败计数。
    #[serde(default = "default_stream_interval")]
    pub interval_secs: u64,
    /// 事件是否同时打一条 tracing 日志（target=pxy.event），方便容器日志采集。
    #[serde(default = "default_true")]
    pub log: bool,
}

impl Default for EventsStreamConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: default_stream_path(),
            max_conns: default_stream_max_conns(),
            queue: default_stream_queue(),
            ping_secs: default_stream_ping(),
            interval_secs: default_stream_interval(),
            log: true,
        }
    }
}

fn default_stream_path() -> String {
    "/events".to_string()
}
fn default_stream_max_conns() -> usize {
    16
}
fn default_stream_queue() -> usize {
    1024
}
fn default_stream_ping() -> u64 {
    25
}
fn default_stream_interval() -> u64 {
    10
}

fn default_events_dir() -> String {
    "./events".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SystemEventsConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_events_dir")]
    pub db_dir: String,
}

impl Default for SystemEventsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            db_dir: default_events_dir(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientEventsConfig {
    /// 关闭时热路径只剩一次原子读，连 channel 都没有。
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_events_dir")]
    pub db_dir: String,
    /// 有界队列容量；满则丢弃并计数，绝不阻塞代理主路径。
    #[serde(default = "default_events_queue")]
    pub queue_capacity: usize,
    /// 定时刷盘周期（毫秒），空闲时也按此周期刷。
    #[serde(default = "default_events_flush_ms")]
    pub flush_interval_ms: u64,
    /// 攒够多少行立即刷盘。
    #[serde(default = "default_events_batch")]
    pub batch_max_rows: usize,
    /// 单段最多行数，达到即滚动。
    #[serde(default = "default_events_table_rows")]
    pub table_max_rows: u64,
    /// 单段最长天数，达到即滚动。
    #[serde(default = "default_events_table_days")]
    pub table_max_days: u64,
    /// 最多保留多少个历史段，超出删除最旧的。
    #[serde(default = "default_events_history")]
    pub max_history_tables: usize,
}

impl Default for ClientEventsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            db_dir: default_events_dir(),
            queue_capacity: default_events_queue(),
            flush_interval_ms: default_events_flush_ms(),
            batch_max_rows: default_events_batch(),
            table_max_rows: default_events_table_rows(),
            table_max_days: default_events_table_days(),
            max_history_tables: default_events_history(),
        }
    }
}

fn default_events_queue() -> usize {
    4096
}
fn default_events_flush_ms() -> u64 {
    1000
}
fn default_events_batch() -> usize {
    500
}
fn default_events_table_rows() -> u64 {
    100_000
}
fn default_events_table_days() -> u64 {
    30
}
fn default_events_history() -> usize {
    30
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProxyServerConfig {
    pub http_proxy_enable: bool,
    pub https_proxy_enable: bool,
    pub socks5_proxy_enable: bool,

    pub ws_proxy: Option<WsProxyConfig>,
    pub web_ui: Option<WebUiConfig>,

    pub allow_anonymous: bool,
    pub no_tls_enable: bool,
    #[serde(default)]
    pub bind_address: Option<String>,
    #[serde(default)]
    pub bind_port: Option<u16>,

    pub tls_enable: bool,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    /// Optional TLS listener port for Web UI and WS proxy.
    /// If not set and `tls_enable=true`, default is `bind_port + 1`.
    pub tls_bind_port: Option<u16>,

    pub log: Option<LogConfig>,

    /// 指标采集总开关（重启生效）
    #[serde(default)]
    pub metrics_enable: bool,
    /// Prometheus 文本暴露（重启生效，需 metrics_enable=true）
    #[serde(default)]
    pub prometheus_enable: bool,
    /// Prometheus 指标路径，默认 /metrics
    #[serde(default)]
    pub metrics_path: Option<String>,
    /// 健康检查开关，默认 true
    #[serde(default)]
    pub healthz_enable: Option<bool>,
    /// 健康检查路径，默认 /healthz
    #[serde(default)]
    pub healthz_path: Option<String>,
    /// 最大并发连接数，0 = 不限制（重启生效）
    #[serde(default)]
    pub max_conn: usize,
    /// 节点名，会出现在错误页，便于定位是哪个节点配置的问题（重启生效）
    #[serde(default)]
    pub node_name: Option<String>,
    /// 上游连接超时毫秒，默认 30000（重启生效）
    #[serde(default)]
    pub upstream_timeout_ms: Option<u64>,
    /// 降级粘滞在备选后，多久重新尝试首选上游（秒）。0 = 永不回切。默认 60。
    pub failover_switch_back_secs: Option<u64>,
    /// 是否允许本地直连：匹配不上规则时是否允许直接连接目标。为 false 时禁止直连。
    #[serde(default = "default_true")]
    pub allow_direct_access: bool,
    /// 直连策略模式：`white`（默认）或 `black`。
    /// white：白名单命中即**优先直连**（跳过规则匹配），且是唯一允许直连的集合；
    /// black：规则匹配优先，规则未命中要直连时用黑名单兜底拒绝。
    #[serde(default = "default_direct_access_mode")]
    pub direct_access_mode: String,
    /// 直连白名单：格式 CIDR、CIDR:port、IP:port 或 CIDR:[port,range,...]。空列表在 white 模式下表示不限制。
    #[serde(default)]
    pub direct_access_white_list: Vec<String>,
    /// 直连黑名单：格式同上，仅在 black 模式下、规则未命中要直连时生效。
    #[serde(default)]
    pub direct_access_black_list: Vec<String>,

    #[serde(default)]
    pub users: Vec<UserConfig>,
    #[serde(default)]
    pub dns_domains: Vec<DnsDomainConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
}

fn default_direct_access_mode() -> String {
    "white".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WsProxyConfig {
    pub enable: bool,
    pub path: String,
    pub token: String,
    /// 每分钟请求限制（按客户端 IP）。0 表示不限制；1 表示每分钟最多 1 次，以此类推。超限返回 429。
    #[serde(default)]
    pub rate_limit_per_minute: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebUiConfig {
    pub enable: bool,
    pub path: String,
    /// 外置静态资源目录（磁盘优先，缺文件回退编译期内嵌版本）。
    /// 为空表示只用内嵌资源。启动期字段，改动需重启生效。
    #[serde(default)]
    pub assets_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LogConfig {
    pub enable: bool,
    pub level: String,
    pub path: String,
    #[serde(default)]
    pub encoding: Option<String>,
    /// 日志滚动：never|minutely|hourly|daily，默认 never
    #[serde(default)]
    pub rolling: Option<String>,
    /// 保留滚动文件数，0/缺省 = 不清理
    #[serde(default)]
    pub max_files: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UserConfig {
    pub name: String,
    pub password: String,
    pub auth_rules: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
}

/// 端口隧道端点：在本机 bind_address 上监听，经上游转发到 target。
/// tunnel_name 在每条 rule 内唯一。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TunnelEndpoint {
    pub tunnel_name: String,
    pub name: String,
    pub target: String,
    /// 本地监听地址，如 127.0.0.1:18889。缺失时该端点不会启动监听。
    #[serde(default, rename = "bind_address")]
    pub bind_address: Option<String>,
}

/// Optional Encrypted Client Hello (ECH) for rules whose target is `wss://...`.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RuleWssEchYaml {
    #[serde(default)]
    pub enable: bool,
    /// Inner TLS hostname (ECH + DoH query). Defaults to `Host` header hostname or URL host.
    #[serde(default)]
    pub inner_hostname: Option<String>,
    /// TCP connect target when split from URL (e.g. outer CDN name). Defaults to URL host.
    #[serde(default, rename = "connect-host")]
    pub connect_host: Option<String>,
    /// Raw ECHConfigList (TLS binary). If set, DoH lookup is skipped.
    #[serde(default, rename = "ech-config-file")]
    pub ech_config_file: Option<String>,
    /// When no `ech-config-file`, fetch `echconfig` via DNS-over-HTTPS (default true).
    #[serde(default = "default_true")]
    pub ech_doh_lookup: bool,
    /// Use Cloudflare DoH (`1.1.1.1`); if false use Google.
    #[serde(default = "default_true", rename = "ech-doh-cloudflare")]
    pub ech_doh_cloudflare: bool,
}

/// 反向隧道声明：把本机（连接方 A）的 `target` 通过 `rule` 暴露到对端（B）的 `registry_address`。
/// B 监听该地址，收到连接后通知 A 回连，数据经 ws 到达 A 的 target。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OpenTunnelEndpoint {
    pub tunnel_name: String,
    pub name: Option<String>,
    /// 本机要暴露的服务：`host:port`，或 `exec:<命令行>`（回连时在该机器上 forkpty 起进程）
    pub target: String,
    /// 对端要监听的地址，如 0.0.0.0:30023
    #[serde(default = "default_registry", rename = "registry_address")]
    pub registry_address: String,
    /// 目前仅支持 tcp
    #[serde(default = "default_tunnel_type", rename = "type")]
    pub kind: String,
}

fn default_registry() -> String {
    "127.0.0.1:0".to_string()
}

fn default_tunnel_type() -> String {
    "tcp".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleConfig {
    pub name: String,
    pub target: String,
    pub domains: Option<String>,
    pub headers: Option<Vec<HeaderConfig>>,
    #[serde(default, rename = "tunnels", alias = "websocket-tunnel")]
    pub tunnels: Option<Vec<TunnelEndpoint>>,
    /// 反向隧道：本机声明开放端口，由对端（B，ws 服务端）落地监听。
    #[serde(default, rename = "open-tunnels", alias = "open_tunnels")]
    pub open_tunnels: Option<Vec<OpenTunnelEndpoint>>,
    #[serde(default, rename = "wss-ech")]
    pub wss_ech: Option<RuleWssEchYaml>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum HeaderConfig {
    Map(BTreeMap<String, String>),
    Line(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DnsDomainConfig {
    pub name: String,
    pub domains: Option<String>,
    #[serde(default)]
    pub servers: Vec<String>,
}

pub fn load_config(path: &str) -> anyhow::Result<Config> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("读取配置文件 {path} 失败: {e}"))?;
    let cfg: Config = serde_yaml::from_str(&content)
        .map_err(|e| anyhow::anyhow!("配置文件 {path} 解析失败: {e}"))?;
    validate_config(&cfg).map_err(|e| anyhow::anyhow!("配置文件 {path} 校验失败: {e}"))?;
    Ok(cfg)
}

/// 配置预检查：只做字段级语义校验，给出精确字段路径。任何一项失败都不允许部分生效。
pub fn validate_config(cfg: &Config) -> anyhow::Result<()> {
    let ps = &cfg.proxy_server;

    if ps.prometheus_enable && !ps.metrics_enable {
        anyhow::bail!(
            "proxy_server.prometheus_enable=true 但 metrics_enable=false；未开启采集无法暴露指标"
        );
    }
    if let Some(p) = &ps.metrics_path {
        if !p.starts_with('/') {
            anyhow::bail!("proxy_server.metrics_path 必须以 '/' 开头，当前为 {p:?}");
        }
    }
    if let Some(p) = &ps.healthz_path {
        if !p.starts_with('/') {
            anyhow::bail!("proxy_server.healthz_path 必须以 '/' 开头，当前为 {p:?}");
        }
    }
    if let Some(t) = ps.upstream_timeout_ms {
        if t == 0 {
            anyhow::bail!("proxy_server.upstream_timeout_ms 必须 > 0（0 会立即超时）");
        }
        if t > 600_000 {
            anyhow::bail!("proxy_server.upstream_timeout_ms={t} 超过 600000（10 分钟）上限");
        }
    }
    if let Some(s) = ps.failover_switch_back_secs {
        if s > 86_400 {
            anyhow::bail!("proxy_server.failover_switch_back_secs={s} 超过 86400（1 天）上限");
        }
    }
    if let Some(log) = &ps.log {
        if let Some(r) = &log.rolling {
            let rl = r.to_ascii_lowercase();
            if !matches!(rl.as_str(), "never" | "minutely" | "hourly" | "daily") {
                anyhow::bail!(
                    "proxy_server.log.rolling 仅支持 never|minutely|hourly|daily，当前为 {r:?}"
                );
            }
        }
        if log.enable && log.path.trim().is_empty() {
            anyhow::bail!("proxy_server.log.enable=true 但 proxy_server.log.path 为空");
        }
    }
    Ok(())
}

pub fn save_config(path: &str, cfg: &Config) -> anyhow::Result<()> {
    let yaml = serde_yaml::to_string(cfg)?;
    std::fs::write(path, yaml)?;
    Ok(())
}

