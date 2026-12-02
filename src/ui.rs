use crate::config::Config;
use crate::dns::DnsManager;
use crate::model::{CompiledRules, UpstreamTarget};
use crate::stats::DailyStats;
use crate::AppState;
use bytes::Bytes;
use url::Url;
use http_body_util::combinators::BoxBody;
use http_body_util::Full;
use http_body_util::BodyExt;
use hyper::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use hyper::{Method, Request, Response, StatusCode};
use std::collections::HashMap;
use base64::Engine;
use std::convert::Infallible;

/// 解析 Basic 头并校验用户；返回当前登录用户（用于按 auth_rules 过滤隧道等）。
pub fn current_ui_user<'a>(
    auth_header: Option<&str>,
    users: &'a HashMap<String, crate::model::User>,
) -> Option<&'a crate::model::User> {
    let h = auth_header?;
    let b64 = h.trim().strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (u, p) = s.split_once(':')?;
    let user = users.get(u)?;
    if user.password != p {
        return None;
    }
    Some(user)
}

fn resp(code: StatusCode, body: String) -> Response<BoxBody<Bytes, Infallible>> {
    let full = Full::new(Bytes::from(body));
    Response::builder()
        .status(code)
        .header("content-type", "text/html; charset=utf-8")
        .body(full.boxed())
        .unwrap()
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn resp_unauthorized() -> Response<BoxBody<Bytes, Infallible>> {
    let mut r = resp(StatusCode::UNAUTHORIZED, "unauthorized".to_string());
    r.headers_mut().insert(
        WWW_AUTHENTICATE,
        hyper::header::HeaderValue::from_static("Basic realm=\"p-proxy-ui\""),
    );
    r
}

const LAYOUT_CSS: &str = r#"
:root { --bg:#0f0f12; --card:#18181c; --border:#2a2a30; --text:#e4e4e7; --muted:#71717a; --accent:#3b82f6; --hover:#27272a; }
* { box-sizing:border-box; }
body { margin:0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); min-height:100vh; display:flex; }
.sidebar { width:220px; flex-shrink:0; background: var(--card); border-right:1px solid var(--border); padding:1rem 0; }
.sidebar a { display:block; padding:0.6rem 1.25rem; color: var(--text); text-decoration:none; font-size:0.9rem; }
.sidebar a:hover { background: var(--hover); }
.sidebar a.active { background: var(--accent); color:#fff; }
.main { flex:1; padding:1.5rem 2rem; overflow-auto; }
h1 { font-size:1.5rem; margin:0 0 1rem; font-weight:600; }
.card { background: var(--card); border:1px solid var(--border); border-radius:8px; padding:1.25rem; margin-bottom:1rem; }
.card h2 { font-size:1.1rem; margin:0 0 0.75rem; font-weight:500; }
label { display:block; margin-bottom:0.25rem; font-size:0.875rem; color: var(--muted); }
input, select, textarea { width:100%; max-width:400px; padding:0.5rem 0.75rem; border:1px solid var(--border); border-radius:6px; background: var(--bg); color: var(--text); font-size:0.9rem; }
textarea { min-height:80px; resize:vertical; }
button, .btn { display:inline-block; padding:0.5rem 1rem; background: var(--accent); color:#fff; border:none; border-radius:6px; cursor:pointer; font-size:0.9rem; text-decoration:none; }
button:hover, .btn:hover { opacity:0.9; }
.btn-secondary { background: var(--hover); }
.flash { padding:0.5rem 1rem; border-radius:6px; margin-bottom:1rem; }
.flash.ok { background:#166534; color:#dcfce7; }
.flash.err { background:#991b1b; color:#fecaca; }
table { width:100%; border-collapse:collapse; }
th, td { text-align:left; padding:0.5rem 0.75rem; border-bottom:1px solid var(--border); font-size:0.875rem; }
th { color: var(--muted); font-weight:500; }
.del { color:#f87171; text-decoration:none; font-size:0.85rem; }
.del:hover { text-decoration:underline; }
.edt { color:#3b82f6; text-decoration:none; font-size:0.85rem; margin-right:0.5rem; }
.edt:hover { text-decoration:underline; }
.hint { color: var(--muted); font-size:0.85rem; line-height:1.5; margin:0 0 1rem; }
"#;

// 编译期内嵌的静态资源：外置目录缺失对应文件时回退到这里，保证单文件分发仍可用。
const WEB_INDEX: &str = include_str!("../web/index.html");
const WEB_CONFIG: &str = include_str!("../web/config.html");
const WEB_STATS: &str = include_str!("../web/stats.html");
const WEB_LOGS: &str = include_str!("../web/logs.html");
const WEB_CSS: &str = include_str!("../web/app.css");
const WEB_JS: &str = include_str!("../web/app.js");

/// 保存并把「可热更」的部分换进运行态。
///
/// 红线：**冷字段一律沿用运行中的值**。监听地址/端口、no_tls、TLS 证书、日志后端都在进程启动时
/// 绑定或初始化，UI 改了只会写盘、下次重启才变（容器里 bind_port 还和 compose 的端口映射死绑，
/// 改了等于让服务不可达）。所以这些字段从 new_cfg 里被剔除，只保留旧值。
async fn apply_config(state: &AppState, new_cfg: &Config) -> anyhow::Result<()> {
    // 统一走主模块的实现：冷字段强制沿用运行值、先校验后原子写、保存后按 live 重渲染，
    // 同时把 events 参数热更（批次边界生效，不重置队列/轮转）。
    crate::apply_runtime_config(state, new_cfg, true).await
}


fn json_resp(body: String) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap()
}

fn resp_static(mime: &str, body: String, source: &str) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", mime)
        .header("cache-control", "no-store")
        .header("x-asset-source", source)
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap()
}

fn text_resp(code: StatusCode, body: String) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap()
}

/// 路径 → 固定资源名。只映射白名单内的名字，天然挡住 ../ 之类的穿越。
fn static_route(path: &str) -> Option<(String, &'static str)> {
    let rest = match path.strip_prefix("/ui/") {
        Some(r) => r,
        None => {
            return match path {
                "/ui" | "/ui/overview" => {
                    Some(("index.html".to_string(), "text/html; charset=utf-8"))
                }
                _ => None,
            }
        }
    };
    if rest.is_empty() {
        return Some(("index.html".to_string(), "text/html; charset=utf-8"));
    }
    // 只允许单层文件名：挡掉 ../ 与多级路径
    if rest.contains('/') || rest.contains('\\') || rest.contains("..") {
        return None;
    }
    let mime = match rest.rsplit_once('.') {
        Some((_, ext)) => match ext {
            "html" => "text/html; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "js" => "application/javascript; charset=utf-8",
            "json" => "application/json; charset=utf-8",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "ico" => "image/x-icon",
            "woff2" => "font/woff2",
            "txt" => "text/plain; charset=utf-8",
            _ => return None,
        },
        None => {
            if !matches!(rest, "config" | "stats" | "logs") {
                return None;
            }
            return Some((format!("{rest}.html"), "text/html; charset=utf-8"));
        }
    };
    Some((rest.to_string(), mime))
}

/// 读资源：外置目录优先（便于热改 UI 不重编译），缺失则回退内嵌。返回 (内容, 来源)。
fn read_asset(cfg: &Config, name: &str) -> Option<(String, &'static str)> {
    if let Some(dir) = cfg
        .proxy_server
        .web_ui
        .as_ref()
        .and_then(|w| w.assets_dir.as_deref())
        .filter(|d| !d.is_empty())
    {
        let p = std::path::Path::new(dir).join(name);
        if p.is_file() {
            if let Ok(s) = std::fs::read_to_string(&p) {
                return Some((s, "disk"));
            }
        }
    }
    let embedded = match name {
        "index.html" => WEB_INDEX,
        "config.html" => WEB_CONFIG,
        "stats.html" => WEB_STATS,
        "logs.html" => WEB_LOGS,
        "app.css" => WEB_CSS,
        "app.js" => WEB_JS,
        _ => return None,
    };
    Some((embedded.to_string(), "embedded"))
}

/// 上游目标的简短展示。
fn target_label(t: &UpstreamTarget) -> String {
    match t {
        UpstreamTarget::HttpProxy { host, port } => format!("HTTP {host}:{port}"),
        UpstreamTarget::Socks5Proxy { host, port } => format!("SOCKS5 {host}:{port}"),
        UpstreamTarget::WsProxy { url_template, .. } => url_template.clone(),
    }
}

/// 概览接口：节点、连接、字节、降级、开关状态、规则表。前端据此算速率。
async fn overview_json(state: &AppState, cfg: &Config, rules: &CompiledRules) -> String {
    use std::sync::atomic::Ordering;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (m, asset) = {
        let g = state.read().await;
        (g.metrics.clone(), read_asset(cfg, "index.html").map(|(_, s)| s).unwrap_or("embedded"))
    };
    let node = cfg.proxy_server.node_name.as_deref().unwrap_or("unknown");
    let ver = cfg.version.as_deref().unwrap_or("");
    let log_on = cfg.proxy_server.log.as_ref().map(|l| l.enable).unwrap_or(false);
    let metrics_on = cfg.proxy_server.metrics_enable && cfg.proxy_server.prometheus_enable;
    let rule_rows: Vec<serde_json::Value> = rules
        .rules
        .iter()
        .map(|r| {
            serde_json::json!({
                "name": r.name,
                "targets": r.targets.iter().map(target_label).collect::<Vec<_>>(),
                "domains": r.patterns.len(),
            })
        })
        .collect();
    serde_json::json!({
        "ok": true,
        "ts": now,
        "uptime": now.saturating_sub(m.start_unix()),
        "node": node,
        "version": ver,
        "conns_active": m.conns_active.load(Ordering::Relaxed).max(0),
        "conns_total": m.conns_total.load(Ordering::Relaxed),
        "conns_rejected": m.conns_rejected.load(Ordering::Relaxed),
        "bytes_in": m.bytes_in.load(Ordering::Relaxed),
        "bytes_out": m.bytes_out.load(Ordering::Relaxed),
        "upstream_errors": m.upstream_errors.load(Ordering::Relaxed),
        "fallbacks": m.upstream_fallbacks.load(Ordering::Relaxed),
        "auth_failures": m.auth_failures.load(Ordering::Relaxed),
        "metrics": metrics_on,
        "log": log_on,
        "events": cfg.events.system.enable,
        "asset": asset,
        "rules": rule_rows,
    })
    .to_string()
}

fn ts_short(ts: &str) -> String {
    if ts.len() >= 19 && ts.as_bytes().get(10) == Some(&b'T') {
        format!("{} {}", &ts[5..10], &ts[11..19])
    } else {
        ts.to_string()
    }
}

/// 把一行日志解析成 (时间, 级别, 消息)；非 JSON 行原样返回。
fn parse_log_line(line: &str) -> (String, String, String) {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
        let ts = v.get("timestamp").and_then(|x| x.as_str()).unwrap_or("");
        let lv = v
            .get("level")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_uppercase();
        let msg = v
            .pointer("/fields/message")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| line.to_string());
        return (ts_short(ts), lv, msg);
    }
    (String::new(), String::new(), line.to_string())
}

/// 日志接口：支持 level 过滤、关键字搜索、条数限制，倒序返回最新在前。
fn logs_json(cfg: &Config, query: Option<&str>) -> String {
    const MAX_LINES: usize = 5000;
    let mut level = String::new();
    let mut kw = String::new();
    let mut limit: usize = 500;
    if let Some(qs) = query {
        for kv in qs.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                let dv = urlencoding::decode(v)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| v.to_string());
                match k {
                    "level" => level = dv.to_uppercase(),
                    "q" => kw = dv,
                    "limit" => limit = dv.parse().unwrap_or(500),
                    _ => {}
                }
            }
        }
    }
    let limit = limit.clamp(1, MAX_LINES);
    let log_path = cfg
        .proxy_server
        .log
        .as_ref()
        .map(|l| l.path.clone())
        .unwrap_or_else(|| "proxy.log".to_string());
    let (text, err) = match std::fs::read_to_string(&log_path) {
        Ok(s) => (s, String::new()),
        Err(e) => (String::new(), format!("读取日志失败：{e}")),
    };
    let all: Vec<&str> = text.lines().collect();
    let total = all.len();
    let kw_l = kw.to_lowercase();
    let mut picked: Vec<serde_json::Value> = Vec::new();
    for line in all.iter().rev() {
        if picked.len() >= limit {
            break;
        }
        let (ts, lv, msg) = parse_log_line(line);
        if !level.is_empty() && lv != level {
            continue;
        }
        if !kw_l.is_empty()
            && !msg.to_lowercase().contains(&kw_l)
            && !line.to_lowercase().contains(&kw_l)
        {
            continue;
        }
        picked.push(serde_json::json!({"ts": ts, "level": lv, "msg": msg}));
    }
    let matched = picked.len();
    serde_json::json!({
        "total": total,
        "matched": matched,
        "path": log_path,
        "error": err,
        "lines": picked,
    })
    .to_string()
}

async fn stats_json(stats: &DailyStats) -> String {
    let items = stats.snapshot_today().await;
    let rows: Vec<serde_json::Value> = items
        .iter()
        .map(|(u, c)| serde_json::json!({"user": u, "count": c}))
        .collect();
    serde_json::json!({"today": rows}).to_string()
}

/// 统一的配置保存流程：解析 → 校验 → 热应用 → 原子写盘。
/// 返回 Ok(true) 表示已落盘但含启动期字段、需重启才完全生效。
async fn save_config_text(state: &AppState, text: &str) -> Result<bool, String> {
    let new_cfg: Config = match serde_yaml::from_str::<Config>(text) {
        Ok(c) => c,
        Err(e) => {
            let loc = e
                .location()
                .map(|l| format!("第 {} 行第 {} 列: ", l.line() + 1, l.column() + 1))
                .unwrap_or_default();
            return Err(format!("YAML 解析失败 {loc}{e}"));
        }
    };
    if let Err(e) = crate::config::validate_config(&new_cfg) {
        return Err(format!("校验失败：{e}"));
    }
    let apply = crate::apply_runtime_config(state, &new_cfg, false).await;
    // 启动期字段：热应用必然拒绝，属预期内，配置照常落盘、等重启生效。
    // 其余失败（如端口被占用）说明运行态没接受这份配置 —— 直接不落盘，保持磁盘与内存一致。
    let need_restart = match &apply {
        Ok(()) => false,
        Err(e) if e.to_string().contains("启动期配置") => true,
        Err(e) => return Err(format!("未保存：{e}")),
    };
    let cfg_path = {
        let g = state.read().await;
        g.config_path.clone()
    };
    let tmp = format!("{cfg_path}.tmp{}", std::process::id());
    std::fs::write(&tmp, text).map_err(|e| format!("写入临时文件失败：{e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &cfg_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("替换配置文件失败：{e}"));
    }
    Ok(need_restart)
}

pub async fn handle_ui(
    req: Request<hyper::body::Incoming>,
    state: AppState,
    cfg: &Config,
    rules: &CompiledRules,
    users: &HashMap<String, crate::model::User>,
    dns: Option<&DnsManager>,
    stats: &DailyStats,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    let auth_header = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    if current_ui_user(auth_header, users).is_none() {
        return Ok(resp_unauthorized());
    }

    // web_ui.path 可配（默认 /ui）。内部逻辑统一按 /ui 处理，
    // 这里把真实前缀映射回 /ui，避免把前缀写死在各处路由判断里。
    let ui_prefix = cfg
        .proxy_server
        .web_ui
        .as_ref()
        .map(|w| w.path.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| "/ui".to_string());
    // 目录入口必须带尾斜杠。
    // 页面里资源是相对路径（app.css / app.js），<base> 由内联 JS 注入，但浏览器的
    // preload scanner 会在执行任何 JS 之前先扫描文档并抢跑发起资源请求 —— 此时基准
    // URL 还是 /ui，于是 app.css 被解析成 /app.css，拿不到真实资源。
    // /ui/config、/ui/stats 这类多段路径能靠 location.pathname 反推出前缀，不受影响；
    // 只有 /ui 与 /ui/index.html 两个入口会坏，这里统一 301 到 /ui/。
    if !ui_prefix.is_empty() && ui_prefix != "/" {
        let orig = req.uri().path();
        if orig == ui_prefix || orig == format!("{}/index.html", ui_prefix) {
            let mut loc = format!("{}/", ui_prefix);
            if let Some(q) = req.uri().query() {
                loc.push('?');
                loc.push_str(q);
            }
            return Ok(Response::builder()
                .status(StatusCode::MOVED_PERMANENTLY)
                .header("location", loc)
                .header("content-length", "0")
                .header("cache-control", "no-store")
                .body(http_body_util::Empty::<Bytes>::new().boxed())
                .unwrap());
        }
    }

    let path: String = {
        let raw = req.uri().path().trim_end_matches('/');
        let raw = if raw.is_empty() { "/" } else { raw };
        let hit = !ui_prefix.is_empty()
            && ui_prefix != "/"
            && raw.starts_with(&ui_prefix)
            && (raw.len() == ui_prefix.len() || raw.as_bytes()[ui_prefix.len()] == b'/');
        if hit {
            let rest = &raw[ui_prefix.len()..];
            if rest.is_empty() { "/ui".to_string() } else { format!("/ui{rest}") }
        } else if raw == "/" {
            "/ui".to_string()
        } else {
            raw.to_string()
        }
    };
    let query = req.uri().query().map(|s| s.to_string());

    // ---------- 静态资源与 JSON API：外置目录优先，缺失回退内嵌 ----------
    if path == "/ui/api/overview" {
        return Ok(json_resp(overview_json(&state, cfg, rules).await));
    }
    if path == "/ui/api/logs" {
        return Ok(json_resp(logs_json(cfg, query.as_deref())));
    }
    if path == "/ui/api/stats" {
        return Ok(json_resp(stats_json(stats).await));
    }
    if path == "/ui/api/tunnels" {
        // 隧道运行态快照：配置里的隧道未必都跑起来了（端口被占用、规则不存在等）
        let g = state.read().await;
        let mut out: Vec<serde_json::Value> = Vec::new();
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
            out.push(serde_json::json!({
                "key": k,
                "rule": h.spec.rule_name,
                "name": h.spec.key.rsplit('|').next().unwrap_or(""),
                "bind": h.spec.bind_addr.to_string(),
                "target": format!("{}:{}", h.spec.target_host, h.spec.target_port),
                "status": status,
                "error": error,
            }));
        }
        let body = serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string());
        return Ok(json_resp(body));
    }
    if path == "/ui/api/config" {
        if req.method() == Method::POST {
            let body = req.collect().await?.to_bytes();
            let v: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let text = v.get("yaml").and_then(|x| x.as_str()).unwrap_or("");
            let out = match save_config_text(&state, text).await {
                Ok(need_restart) => {
                    serde_json::json!({"ok": true, "restart_required": need_restart})
                }
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            };
            return Ok(json_resp(out.to_string()));
        }
        let cfg_path = {
            let g = state.read().await;
            g.config_path.clone()
        };
        let yaml = std::fs::read_to_string(&cfg_path).unwrap_or_default();
        return Ok(json_resp(serde_json::json!({"yaml": yaml}).to_string()));
    }
    if req.method() == Method::GET {
        if let Some((name, mime)) = static_route(&path) {
            if let Some((body, source)) = read_asset(cfg, &name) {
                return Ok(resp_static(mime, body, source));
            }
        }
    }


    // 代理目标检查：纯文本诊断输出，例 /ui/check?url=https://example.com
    if path.as_str() == "/ui/check" {
        let raw = query
            .as_deref()
            .unwrap_or("")
            .split('&')
            .find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                if k == "url" || k == "host" {
                    urlencoding::decode(v).ok().map(|x| x.into_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let raw = raw.trim().to_string();
        let (host, port) = if raw.contains("://") {
            match Url::parse(&raw) {
                Ok(u) => (
                    u.host_str().map(|s| s.to_string()).unwrap_or_default(),
                    u.port().or(u.port_or_known_default()).unwrap_or(443),
                ),
                _ => (raw.clone(), 443u16),
            }
        } else if raw.is_empty() {
            (String::new(), 443u16)
        } else {
            (raw.clone(), 443u16)
        };

        let mut out = String::new();
        if host.is_empty() {
            out.push_str("用法: /ui/check?url=https://example.com\n");
        } else {
            let ip = host.parse().ok();
            let mut chosen = rules.select_rule(&host, port, ip);
            let mut resolved_ip = None;
            if chosen.is_none() {
                if let Some(dns) = dns {
                    if let Ok(Some(resolved)) = dns.resolve_ip(&host).await {
                        resolved_ip = Some(resolved);
                        chosen = rules.select_rule(&host, port, Some(resolved));
                    }
                }
            }
            if raw != host {
                out.push_str(&format!("url = {raw}\n"));
            }
            out.push_str(&format!("host = {host}\nport = {port}\n"));
            if let Some(ip) = resolved_ip {
                out.push_str(&format!("dns_ip = {ip}\n"));
            }
            match chosen {
                Some(rule) => {
                    out.push_str(&format!("rule = {}\n", rule.name));
                    match rule.primary() {
                        UpstreamTarget::HttpProxy { host: h, port: p } => {
                            out.push_str(&format!("target = HTTP {h}:{p}\n"));
                            let ok = tokio::net::TcpStream::connect(format!("{h}:{p}")).await.is_ok();
                            out.push_str(&format!("connect_test = {}\n", if ok { "ok" } else { "fail" }));
                        }
                        UpstreamTarget::Socks5Proxy { host: h, port: p } => {
                            out.push_str(&format!("target = SOCKS5 {h}:{p}\n"));
                            let ok = tokio::net::TcpStream::connect(format!("{h}:{p}")).await.is_ok();
                            out.push_str(&format!("connect_test = {}\n", if ok { "ok" } else { "fail" }));
                        }
                        UpstreamTarget::WsProxy { url_template, .. } => {
                            out.push_str(&format!("target = WS {url_template}\nconnect_test = (skipped)\n"));
                        }
                    }
                }
                None => out.push_str("rule = (none)\nfallback = direct\n"),
            }
        }
        return Ok(text_resp(StatusCode::OK, out));
    }

    // 未命中：不再用旧页面兜底
    Ok(text_resp(StatusCode::NOT_FOUND, "not found".to_string()))
}
