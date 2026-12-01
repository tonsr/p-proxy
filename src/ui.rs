use crate::config::{Config, DnsDomainConfig, RuleConfig, TunnelType, UserConfig, WebsocketTunnelEndpoint};
use crate::dns::{parse_dns_groups, DnsManager};
use crate::model::{parse_rules, parse_users, users_by_name, CompiledRules, Rule, UpstreamTarget, User};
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

fn form_val(form: &str, key: &str) -> Option<String> {
    let prefix = format!("{}=", key);
    form.split('&')
        .find(|kv| kv.starts_with(&prefix))
        .and_then(|kv| kv.strip_prefix(&prefix))
        .and_then(|v| urlencoding::decode(v).ok())
        .map(|c| c.to_string())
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

fn layout(active: &str, title: &str, content: &str, flash: Option<(&str, bool)>) -> String {
    let nav = [
        ("/ui/config", "配置"),
        ("/ui/stats", "统计"),
        ("/ui/logs", "日志"),
    ];
    let mut nav_html = String::new();
    for (href, label) in nav {
        let is_active = active == href
            || (matches!(active, "/ui" | "/ui/config") && href == "/ui/config");
        nav_html.push_str(&format!(
            r#"<a href="{}" class="{}">{}</a>"#,
            href,
            if is_active { "active" } else { "" },
            label
        ));
    }
    let flash_html = flash.map(|(msg, ok)| {
        format!(
            r#"<div class="flash {}">{}</div>"#,
            if ok { "ok" } else { "err" },
            html_escape(msg)
        )
    }).unwrap_or_default();
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>{}</title><style>{}</style></head><body>
<div class="sidebar"><a href="/ui">p-proxy</a>{}</div>
<div class="main"><h1>{}</h1>{}{}</div></body></html>"#,
        html_escape(title),
        LAYOUT_CSS,
        nav_html,
        html_escape(title),
        flash_html,
        content
    )
}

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
            if !matches!(
                rest,
                "config" | "stats" | "logs" | "rules" | "users" | "dns" | "basic" | "tunnels" | "check"
            ) {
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
    match apply {
        Ok(()) => Ok(false),
        Err(e) => {
            let s = e.to_string();
            if s.contains("启动期配置") {
                Ok(true)
            } else {
                Err(format!("已写入但热应用失败：{s}"))
            }
        }
    }
}

fn page_config(text: &str) -> String {
    format!(
        r#"<div class="card">
<p class="hint">在线编辑 <code>config.yaml</code>。保存前会完整校验（解析 + 字段语义），任一失败不落盘、不部分生效；
冷字段（监听地址/端口、TLS、日志、指标、max_conn、node_name、upstream_timeout_ms）写入后需重启进程才生效。</p>
<form method="post" action="/ui/config" accept-charset="utf-8">
<textarea name="yaml" spellcheck="false" rows="34" style="width:100%;box-sizing:border-box;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;line-height:1.55;padding:12px;border:1px solid #2a3546;border-radius:8px;background:#0f1419;color:#d6deeb;white-space:pre">{}</textarea>
<p style="margin-top:12px"><button type="submit" class="btn">校验并保存</button></p>
</form></div>"#,
        html_escape(text)
    )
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
    let current_user = match current_ui_user(auth_header, users) {
        Some(u) => u,
        None => return Ok(resp_unauthorized()),
    };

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


    // 配置保存（旧表单入口）：POST /ui/config，返回纯文本结果；新页面走 /ui/api/config
    if path == "/ui/config" && req.method() == Method::POST {
        if req.method() == Method::POST {
            let body = req.collect().await?.to_bytes();
            let form = String::from_utf8_lossy(&body).to_string();
            let raw = form_val(&form, "yaml").unwrap_or_default();
            let text = urlencoding::decode(&raw.replace('+', " "))
                .map(|c| c.into_owned())
                .unwrap_or(raw);
            let cfg_path = {
                let g = state.read().await;
                g.config_path.clone()
            };
            let parsed: Result<Config, serde_yaml::Error> = serde_yaml::from_str(&text);
            let new_cfg = match parsed {
                Err(e) => {
                    let loc = e
                        .location()
                        .map(|l| format!("第 {} 行第 {} 列: ", l.line() + 1, l.column() + 1))
                        .unwrap_or_default();
                    let msg = format!("YAML 解析失败 {} {}", loc, e);
                    return Ok(resp(
                        StatusCode::OK,
                        layout("/ui/config", "配置", &page_config(&text), Some((&msg, false))),
                    ));
                }
                Ok(c) => c,
            };
            if let Err(e) = crate::config::validate_config(&new_cfg) {
                return Ok(resp(
                    StatusCode::OK,
                    layout(
                        "/ui/config",
                        "配置",
                        &page_config(&text),
                        Some((&format!("校验失败：{e}"), false)),
                    ),
                ));
            }
            // 先热应用（不落盘），成功与否都记录；再原子写盘（校验已过，不会出现半写）
            let apply = crate::apply_runtime_config(&state, &new_cfg, false).await;
            let tmp = format!("{cfg_path}.tmp{}", std::process::id());
            if let Err(e) = std::fs::write(&tmp, &text) {
                return Ok(resp(
                    StatusCode::OK,
                    layout(
                        "/ui/config",
                        "配置",
                        &page_config(&text),
                        Some((&format!("写入临时文件失败：{e}"), false)),
                    ),
                ));
            }
            if let Err(e) = std::fs::rename(&tmp, &cfg_path) {
                let _ = std::fs::remove_file(&tmp);
                return Ok(resp(
                    StatusCode::OK,
                    layout(
                        "/ui/config",
                        "配置",
                        &page_config(&text),
                        Some((&format!("替换配置文件失败：{e}"), false)),
                    ),
                ));
            }
            let (msg, ok) = match apply {
                Ok(()) => ("已保存并热生效".to_string(), true),
                Err(e) => {
                    let s = e.to_string();
                    if s.contains("启动期配置") {
                        (format!("已保存；需重启进程生效 —— {s}"), true)
                    } else {
                        (format!("已保存并写入，但热应用失败：{s}"), false)
                    }
                }
            };
            return Ok(resp(
                StatusCode::OK,
                layout("/ui/config", "配置", &page_config(&text), Some((&msg, ok))),
            ));
        }
        let text = std::fs::read_to_string({
            let g = state.read().await;
            g.config_path.clone()
        })
        .unwrap_or_default();
        return Ok(resp(
            StatusCode::OK,
            layout("/ui/config", "配置", &page_config(&text), None),
        ));
    }

    // 已精简的旧页面统一落到配置页
    if matches!(
        path.as_str(),
        "/ui/basic" | "/ui/rules" | "/ui/dns" | "/ui/users" | "/ui/tunnels" | "/ui/check"
    ) {
        let text = std::fs::read_to_string({
            let g = state.read().await;
            g.config_path.clone()
        })
        .unwrap_or_default();
        return Ok(resp(
            StatusCode::OK,
            layout(
                "/ui/config",
                "配置",
                &page_config(&text),
                Some(("该页已精简，规则/用户/域名/隧道统一在 config.yaml 中维护", true)),
            ),
        ));
    }

    // POST save handlers (save and apply)
    if req.method() == Method::POST {
        let body = req.collect().await?.to_bytes();
        let form = String::from_utf8_lossy(&body);

        if path == "/ui/basic" || path.as_str() == "/ui" {
            let mut new_cfg = cfg.clone();
            fn has(form: &str, key: &str) -> bool {
                form.split('&').any(|kv| kv == key || kv.starts_with(&format!("{}=", key)))
            }
            new_cfg.proxy_server.http_proxy_enable = has(&form, "http_proxy_enable");
            new_cfg.proxy_server.https_proxy_enable = has(&form, "https_proxy_enable");
            new_cfg.proxy_server.socks5_proxy_enable = has(&form, "socks5_proxy_enable");
            new_cfg.proxy_server.allow_anonymous = has(&form, "allow_anonymous");
            new_cfg.proxy_server.ws_proxy = Some(crate::config::WsProxyConfig {
                enable: has(&form, "ws_proxy_enable"),
                path: form_val(&form, "ws_proxy_path").unwrap_or_else(|| "/ws".to_string()),
                token: form_val(&form, "ws_proxy_token").unwrap_or_default(),
                rate_limit_per_minute: form_val(&form, "ws_proxy_rate_limit_per_minute")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0),
            });
            new_cfg.proxy_server.web_ui = Some(crate::config::WebUiConfig {
                enable: has(&form, "web_ui_enable"),
                path: form_val(&form, "web_ui_path").unwrap_or_else(|| "/ui".to_string()),
                assets_dir: cfg
                    .proxy_server
                    .web_ui
                    .as_ref()
                    .and_then(|w| w.assets_dir.clone()),
            });
            // 监听/TLS/日志/审计存储属于冷字段：本页不提供，apply_config 会强制沿用运行中的值
            match apply_config(&state, &new_cfg).await {
                Ok(()) => {
                    // 用运行中的配置重新渲染，避免回显旧快照（旧代码就是这里显示旧端口）
                    let live = {
                        let g = state.read().await;
                        g.cfg.clone()
                    };
                    return Ok(resp(StatusCode::OK, layout("/ui", "基本配置", &page_basic(&live), Some(("已保存：立即生效项已应用", true)))));
                }
                Err(e) => return Ok(resp(StatusCode::OK, layout("/ui", "基本配置", &page_basic(cfg), Some((&e.to_string(), false))))),
            }
        }

        if path.as_str() == "/ui/rules" {
            let action = form.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "action").map(|(_,v)| v));
            if action == Some("update") {
                let edit_name = form_val(&form, "edit_name");
                let name = form_val(&form, "name").unwrap_or_default();
                let target = form_val(&form, "target").unwrap_or_default();
                let domains = form_val(&form, "domains").unwrap_or_default();
                if let Some(ref key) = edit_name && !name.is_empty() && !target.is_empty() {
                    let mut new_cfg = cfg.clone();
                    if let Some(pos) = new_cfg.proxy_server.rules.iter().position(|r| r.name == *key) {
                        new_cfg.proxy_server.rules[pos] = RuleConfig {
                            name: name.clone(),
                            target,
                            domains: if domains.is_empty() { None } else { Some(domains) },
                            headers: new_cfg.proxy_server.rules[pos].headers.clone(),
                            websocket_tunnel: new_cfg.proxy_server.rules[pos].websocket_tunnel.clone(),
                            wss_ech: new_cfg.proxy_server.rules[pos].wss_ech.clone(),
                        };
                        match apply_config(&state, &new_cfg).await {
                            Ok(()) => {
                                let (cfg2, rules2) = { let g = state.read().await; (g.cfg.clone(), g.rules.clone()) };
                                return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules2.rules, &cfg2, None), Some(("规则已更新并生效", true)))));
                            }
                            Err(e) => return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules.rules, cfg, edit_name.as_deref()), Some((&e.to_string(), false))))),
                        }
                    }
                }
            }
            if action == Some("add") {
                let name = form_val(&form, "name").unwrap_or_default();
                let target = form_val(&form, "target").unwrap_or_default();
                let domains = form_val(&form, "domains").unwrap_or_default();
                if !name.is_empty() && !target.is_empty() {
                    let mut new_cfg = cfg.clone();
                    new_cfg.proxy_server.rules.push(RuleConfig {
                        name,
                        target,
                        domains: if domains.is_empty() { None } else { Some(domains) },
                        headers: None,
                        websocket_tunnel: None,
                        wss_ech: None,
                    });
                    match apply_config(&state, &new_cfg).await {
                        Ok(()) => return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules.rules, cfg, None), Some(("规则已添加并生效", true))))),
                        Err(e) => return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules.rules, cfg, None), Some((&e.to_string(), false))))),
                    }
                }
            }
            if let Some(del) = form.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "delete").map(|(_,v)| urlencoding::decode(v).unwrap_or(std::borrow::Cow::Borrowed(v)).to_string())) {
                let mut new_cfg = cfg.clone();
                new_cfg.proxy_server.rules.retain(|r| r.name != del);
                let _ = apply_config(&state, &new_cfg).await;
                let (cfg2, rules2) = { let g = state.read().await; (g.cfg.clone(), g.rules.clone()) };
                return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules2.rules, &cfg2, None), Some(("已删除并生效", true)))));
            }
        }

        if path.as_str() == "/ui/dns" {
            let action = form.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "action").map(|(_,v)| v));
            if action == Some("update") {
                let edit_name = form_val(&form, "edit_name");
                let name = form_val(&form, "name").unwrap_or_default();
                let domains = form_val(&form, "domains").unwrap_or_default();
                let servers = form_val(&form, "servers").unwrap_or_default();
                if let Some(ref key) = edit_name && !name.is_empty() {
                    let mut new_cfg = cfg.clone();
                    if let Some(pos) = new_cfg.proxy_server.dns_domains.iter().position(|d| d.name == *key) {
                        new_cfg.proxy_server.dns_domains[pos] = DnsDomainConfig {
                            name,
                            domains: if domains.is_empty() { None } else { Some(domains) },
                            servers: servers.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
                        };
                        if let Err(e) = apply_config(&state, &new_cfg).await {
                            return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(cfg, edit_name.as_deref()), Some((&e.to_string(), false)))));
                        }
                        let g = state.read().await;
                        return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(&g.cfg, None), Some(("已更新并生效", true)))));
                    }
                }
            }
            if action == Some("add") {
                let name = form_val(&form, "name").unwrap_or_default();
                let domains = form_val(&form, "domains").unwrap_or_default();
                let servers = form_val(&form, "servers").unwrap_or_default();
                if !name.is_empty() {
                    let mut new_cfg = cfg.clone();
                    new_cfg.proxy_server.dns_domains.push(DnsDomainConfig {
                        name,
                        domains: if domains.is_empty() { None } else { Some(domains) },
                        servers: servers.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
                    });
                    match apply_config(&state, &new_cfg).await {
                        Ok(()) => return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(cfg, None), Some(("已添加并生效", true))))),
                        Err(e) => return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(cfg, None), Some((&e.to_string(), false))))),
                    }
                }
            }
            if let Some(del) = form.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "delete").map(|(_,v)| urlencoding::decode(v).unwrap_or(std::borrow::Cow::Borrowed(v)).to_string())) {
                let mut new_cfg = cfg.clone();
                new_cfg.proxy_server.dns_domains.retain(|d| d.name != del);
                let _ = apply_config(&state, &new_cfg).await;
                let g = state.read().await;
                return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(&g.cfg, None), Some(("已删除并生效", true)))));
            }
        }

        if path.as_str() == "/ui/users" {
            let action = form.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "action").map(|(_,v)| v));
            if action == Some("update") {
                let edit_name = form_val(&form, "edit_name");
                let name = form_val(&form, "name").unwrap_or_default();
                let password = form_val(&form, "password").unwrap_or_default();
                let auth_rules = form_val(&form, "auth_rules");
                let is_admin = form.split('&').any(|kv| kv == "is_admin=on" || kv == "is_admin=1");
                if let Some(ref key) = edit_name && !name.is_empty() {
                    let mut new_cfg = cfg.clone();
                    if let Some(pos) = new_cfg.proxy_server.users.iter().position(|u| u.name == *key) {
                        new_cfg.proxy_server.users[pos] = UserConfig {
                            name,
                            password: if password.is_empty() { new_cfg.proxy_server.users[pos].password.clone() } else { password },
                            auth_rules,
                            is_admin,
                        };
                        if let Err(e) = apply_config(&state, &new_cfg).await {
                            return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(cfg, edit_name.as_deref()), Some((&e.to_string(), false)))));
                        }
                        let g = state.read().await;
                        return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(&g.cfg, None), Some(("已更新并生效", true)))));
                    }
                }
            }
            if action == Some("add") {
                let name = form_val(&form, "name").unwrap_or_default();
                let password = form_val(&form, "password").unwrap_or_default();
                let auth_rules = form_val(&form, "auth_rules");
                let is_admin = form.split('&').any(|kv| kv == "is_admin=on" || kv == "is_admin=1");
                if !name.is_empty() {
                    let mut new_cfg = cfg.clone();
                    new_cfg.proxy_server.users.push(UserConfig {
                        name,
                        password,
                        auth_rules,
                        is_admin,
                    });
                    match apply_config(&state, &new_cfg).await {
                        Ok(()) => return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(cfg, None), Some(("用户已添加并生效", true))))),
                        Err(e) => return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(cfg, None), Some((&e.to_string(), false))))),
                    }
                }
            }
            if let Some(del) = form.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "delete").map(|(_,v)| urlencoding::decode(v).unwrap_or(std::borrow::Cow::Borrowed(v)).to_string())) {
                let mut new_cfg = cfg.clone();
                new_cfg.proxy_server.users.retain(|u| u.name != del);
                let _ = apply_config(&state, &new_cfg).await;
                let g = state.read().await;
                return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(&g.cfg, None), Some(("已删除并生效", true)))));
            }
        }
    }

    // GET pages
    if path.as_str() == "/ui/stats" {
        let items = stats.snapshot_today().await;
        let mut list = String::new();
        for (u, c) in items {
            list.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>", html_escape(&u), c));
        }
        let content = format!(r#"<div class="card"><h2>今日请求统计 (UTC)</h2><table><tr><th>用户</th><th>次数</th></tr>{}</table></div>"#, list);
        return Ok(resp(StatusCode::OK, layout("/ui/stats", "统计", &content, None)));
    }

    if path.as_str() == "/ui/logs" {
        const MAX_TAIL_LINES: usize = 500;
        let log_path = cfg.proxy_server.log.as_ref().map(|l| l.path.as_str()).unwrap_or("proxy.log");
        let content = match std::fs::read_to_string(log_path) {
            Ok(s) => {
                let lines: Vec<&str> = s.lines().collect();
                let start = lines.len().saturating_sub(MAX_TAIL_LINES);
                lines[start..].join("\n")
            }
            Err(e) => format!("(read error: {})", e),
        };
        let body = format!(
            "<div class=\"card\"><h2>日志 (最近 {} 行)</h2><pre style=\"white-space:pre-wrap;font-size:12px;overflow:auto;max-height:70vh;\">{}</pre><p><a href=\"/ui/logs\" class=\"btn\">刷新</a></p></div>",
            MAX_TAIL_LINES,
            html_escape(&content)
        );
        return Ok(resp(StatusCode::OK, layout("/ui/logs", "日志", &body, None)));
    }

    if path.as_str() == "/ui/tunnels" {
        let body = page_tunnels(cfg, current_user);
        return Ok(resp(StatusCode::OK, layout("/ui/tunnels", "隧道端点", &body, None)));
    }

    if path.as_str() == "/ui/check" {
        let raw = query.as_deref().unwrap_or("").split('&')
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
                Ok(u) => {
                    let h = u.host_str().map(|s| s.to_string()).unwrap_or_default();
                    let p = u.port().or(u.port_or_known_default()).unwrap_or(443);
                    (h, p)
                }
                _ => (raw.clone(), 443u16),
            }
        } else if raw.is_empty() {
            (String::new(), 443u16)
        } else {
            (raw.clone(), 443u16)
        };
        let mut result = String::new();
        result.push_str(r#"<div class="card"><h2>代理目标检查</h2><form method="GET" action="/ui/check"><label>URL 或 Host</label>"#);
        result.push_str(&format!(r#"<input name="url" placeholder="https://example.com 或 example.com" value="{}" style="width:100%;max-width:32em;" /><button type="submit">检查</button></form>"#, html_escape(&raw)));
        if !host.is_empty() {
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
            result.push_str("<h3>结果</h3><pre>");
            if raw != host {
                result.push_str(&format!("url = {}\n", html_escape(&raw)));
            }
            result.push_str(&format!("host = {}\n", host));
            result.push_str(&format!("port = {}\n", port));
            if let Some(ip) = resolved_ip {
                result.push_str(&format!("dns_ip = {}\n", ip));
            }
            match chosen {
                Some(rule) => {
                    result.push_str(&format!("rule = {}\n", rule.name));
                    match rule.primary() {
                        UpstreamTarget::HttpProxy { host: h, port: p } => {
                            result.push_str(&format!("target = HTTP {}:{}\n", h, p));
                            let ok = tokio::net::TcpStream::connect(format!("{}:{}", h, p)).await.is_ok();
                            result.push_str(&format!("connect_test = {}\n", if ok { "ok" } else { "fail" }));
                        }
                        UpstreamTarget::Socks5Proxy { host: h, port: p } => {
                            result.push_str(&format!("target = SOCKS5 {}:{}\n", h, p));
                            let ok = tokio::net::TcpStream::connect(format!("{}:{}", h, p)).await.is_ok();
                            result.push_str(&format!("connect_test = {}\n", if ok { "ok" } else { "fail" }));
                        }
                        UpstreamTarget::WsProxy { url_template, .. } => {
                            result.push_str(&format!("target = WS {}\n", url_template));
                            result.push_str("connect_test = (skipped)\n");
                        }
                    }
                }
                None => {
                    result.push_str("rule = (none)\nfallback = direct\n");
                }
            }
            result.push_str("</pre>");
        }
        result.push_str("</div>");
        return Ok(resp(StatusCode::OK, layout("/ui/check", "检查", &result, None)));
    }

    if path.as_str() == "/ui/rules" {
        let edit_name = query.as_deref().and_then(|q| q.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "edit").map(|(_,v)| urlencoding::decode(v).ok().map(|c| c.to_string())))).flatten();
        if let Some(ref q) = query {
            for kv in q.split('&') {
                if let Some(("delete", v)) = kv.split_once('=') {
                    let del = urlencoding::decode(v).unwrap_or(std::borrow::Cow::Borrowed(v)).to_string();
                    let mut new_cfg = cfg.clone();
                    new_cfg.proxy_server.rules.retain(|r| r.name != del);
                    let _ = apply_config(&state, &new_cfg).await;
                    let (cfg2, rules2) = { let g = state.read().await; (g.cfg.clone(), g.rules.clone()) };
                    return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules2.rules, &cfg2, None), Some(("已删除并生效", true)))));
                }
            }
        }
        return Ok(resp(StatusCode::OK, layout("/ui/rules", "规则管理", &page_rules(&rules.rules, cfg, edit_name.as_deref()), None)));
    }

    if path.as_str() == "/ui/dns" {
        let edit_name = query.as_deref().and_then(|q| q.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "edit").map(|(_,v)| urlencoding::decode(v).ok().map(|c| c.to_string())))).flatten();
        if let Some(ref q) = query {
            for kv in q.split('&') {
                if let Some(("delete", v)) = kv.split_once('=') {
                    let del = urlencoding::decode(v).unwrap_or(std::borrow::Cow::Borrowed(v)).to_string();
                    let mut new_cfg = cfg.clone();
                    new_cfg.proxy_server.dns_domains.retain(|d| d.name != del);
                    let _ = apply_config(&state, &new_cfg).await;
                    let g = state.read().await;
                    return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(&g.cfg, None), Some(("已删除并生效", true)))));
                }
            }
        }
        return Ok(resp(StatusCode::OK, layout("/ui/dns", "域名解析", &page_dns(cfg, edit_name.as_deref()), None)));
    }

    if path.as_str() == "/ui/users" {
        let edit_name = query.as_deref().and_then(|q| q.split('&').find_map(|kv| kv.split_once('=').filter(|(k,_)| *k == "edit").map(|(_,v)| urlencoding::decode(v).ok().map(|c| c.to_string())))).flatten();
        if let Some(ref q) = query {
            for kv in q.split('&') {
                if let Some(("delete", v)) = kv.split_once('=') {
                    let del = urlencoding::decode(v).unwrap_or(std::borrow::Cow::Borrowed(v)).to_string();
                    let mut new_cfg = cfg.clone();
                    new_cfg.proxy_server.users.retain(|u| u.name != del);
                    let _ = apply_config(&state, &new_cfg).await;
                    let g = state.read().await;
                    return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(&g.cfg, None), Some(("已删除并生效", true)))));
                }
            }
        }
        return Ok(resp(StatusCode::OK, layout("/ui/users", "用户管理", &page_users(cfg, edit_name.as_deref()), None)));
    }

    // /ui -> 基本配置
    Ok(resp(StatusCode::OK, layout("/ui", "基本配置", &page_basic(cfg), None)))
}

fn page_basic(cfg: &Config) -> String {
    let ps = &cfg.proxy_server;
    let (ws_enable, ws_path, ws_token, ws_rate_limit) = ps.ws_proxy.as_ref()
        .map(|w| (w.enable, w.path.as_str(), w.token.as_str(), w.rate_limit_per_minute))
        .unwrap_or((false, "/ws", "", 0));
    let (web_ui_enable, web_ui_path) = ps.web_ui.as_ref()
        .map(|w| (w.enable, w.path.as_str()))
        .unwrap_or((true, "/ui"));
    format!(
        r#"<form method="POST" action="/ui">
<div class="card"><h2>代理开关（保存即生效）</h2>
<label><input type="checkbox" name="http_proxy_enable" {} /> HTTP 代理</label><br/>
<label><input type="checkbox" name="https_proxy_enable" {} /> HTTPS 代理</label><br/>
<label><input type="checkbox" name="socks5_proxy_enable" {} /> SOCKS5 代理</label><br/>
<label><input type="checkbox" name="allow_anonymous" {} /> 允许匿名</label><br/>
</div>
<div class="card"><h2>WS 代理服务端（保存即生效）</h2>
<label><input type="checkbox" name="ws_proxy_enable" {} /> 启用</label><br/>
<label>路径</label><input name="ws_proxy_path" value="{}" placeholder="/ws" />
<label>token</label><input name="ws_proxy_token" value="{}" placeholder="连接校验 token" />
<label>每分钟请求限制（0 不限制）</label><input name="ws_proxy_rate_limit_per_minute" type="number" min="0" value="{}" placeholder="0" />
</div>
<div class="card"><h2>Web UI（保存即生效）</h2>
<label><input type="checkbox" name="web_ui_enable" {} /> 启用</label><br/>
<label>路径</label><input name="web_ui_path" value="{}" placeholder="/ui" />
</div>
<p class="hint">端口 / 绑定地址 / TLS 证书 / 日志后端 / 审计存储等冷配置不在本页：改了必须重启容器才生效，请直接改 config.yaml。本页只列保存即生效项。</p>
<button type="submit">保存（立即生效）</button>
</form>"#,
        if ps.http_proxy_enable { "checked" } else { "" },
        if ps.https_proxy_enable { "checked" } else { "" },
        if ps.socks5_proxy_enable { "checked" } else { "" },
        if ps.allow_anonymous { "checked" } else { "" },
        if ws_enable { "checked" } else { "" },
        html_escape(ws_path),
        html_escape(ws_token),
        ws_rate_limit,
        if web_ui_enable { "checked" } else { "" },
        html_escape(web_ui_path),
    )
}

fn page_tunnels(cfg: &Config, current_user: &User) -> String {
    let mut rows = String::new();
    for rule in &cfg.proxy_server.rules {
        let allowed = current_user.is_admin || current_user.allowed_rules.contains(&rule.name);
        if !allowed {
            continue;
        }
        let Some(ref endpoints) = rule.websocket_tunnel else { continue };
        for ep in endpoints {
            let rule_enc = urlencoding::encode(&rule.name);
            let tunnel_enc = urlencoding::encode(&ep.tunnel_name);
            let type_str = match ep.type_ {
                TunnelType::Ssh => "SSH",
                TunnelType::Tcp => "TCP",
            };
            let action_cell = match ep.type_ {
                TunnelType::Ssh => "-".to_string(),
                TunnelType::Tcp => {
                    let addr = ep
                        .bind_address
                        .as_deref()
                        .unwrap_or("—")
                        .to_string();
                    format!(r#"<span title="连接此地址访问隧道">{}</span>"#, html_escape(&addr))
                }
            };
            rows.push_str(&format!(
                r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
                html_escape(&rule.name),
                html_escape(&ep.name),
                type_str,
                html_escape(&ep.tunnel_name),
                html_escape(&ep.target),
                action_cell,
            ));
        }
    }
    if rows.is_empty() {
        return r#"<div class="card"><h2>隧道端点</h2><p>暂无可见隧道端点，或当前用户无权限。</p></div>"#.to_string();
    }
    format!(
        r#"<div class="card"><h2>隧道端点</h2><table><thead><tr><th>规则</th><th>名称</th><th>类型</th><th>端点ID</th><th>目标</th><th>操作 / 绑定地址</th></tr></thead><tbody>{}</tbody></table></div>"#,
        rows
    )
}

fn page_rules(rules: &[Rule], cfg: &Config, edit_name: Option<&str>) -> String {
    let mut rows = String::new();
    for r in rules {
        let target_str = r
            .targets
            .iter()
            .map(|t| match t {
                UpstreamTarget::HttpProxy { host, port } => format!("HTTP {}:{}", host, port),
                UpstreamTarget::Socks5Proxy { host, port } => format!("SOCKS5 {}:{}", host, port),
                UpstreamTarget::WsProxy { url_template, .. } => format!("WS {}", url_template),
            })
            .collect::<Vec<_>>()
            .join(" -> ");
        rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{}</td><td><a href="?edit={}" class="edt">编辑</a><a href="?delete={}" class="del" onclick="return confirm('删除?')">删除</a></td></tr>"#,
            html_escape(&r.name),
            html_escape(&target_str),
            urlencoding::encode(&r.name),
            urlencoding::encode(&r.name),
        ));
    }
    let form_title = edit_name.map(|_| "编辑规则").unwrap_or("添加规则");
    let (form_edit_hidden, form_name_val, form_target_val, form_domains_val) = if let Some(name) = edit_name {
        let rc = cfg.proxy_server.rules.iter().find(|r| r.name == name);
        let (target, domains) = rc.map(|r| (r.target.as_str(), r.domains.as_deref().unwrap_or(""))).unwrap_or(("", ""));
        (
            format!(r#"<input type="hidden" name="action" value="update" /><input type="hidden" name="edit_name" value="{}" />"#, html_escape(name)),
            html_escape(name),
            html_escape(target),
            html_escape(domains),
        )
    } else {
        (
            r#"<input type="hidden" name="action" value="add" />"#.to_string(),
            "".to_string(),
            "".to_string(),
            "".to_string(),
        )
    };
    format!(
        r#"<div class="card"><h2>现有规则</h2><table><tr><th>名称</th><th>目标</th><th></th></tr>{}</table></div>
<div class="card"><h2>{}</h2><form method="POST" action="/ui/rules">
{}<label>名称</label><input name="name" required placeholder="如 prod" value="{}" {} />
<label>目标 (HTTP 1.2.3.4:8080 / SOCKS5 1.2.3.4:1080 / wss://...)</label><input name="target" required placeholder="SOCKS5 10.1.1.91:6001" value="{}" />
<label>domains (逗号或换行，支持 host:port)</label><textarea name="domains" placeholder="192.168.1.1, *.example.com">{}</textarea>
<button type="submit">{}</button>
</form></div>"#,
        rows,
        form_title,
        form_edit_hidden,
        form_name_val,
        if edit_name.is_some() { "readonly" } else { "" },
        form_target_val,
        form_domains_val,
        if edit_name.is_some() { "更新并应用" } else { "添加并应用" }
    )
}

fn page_dns(cfg: &Config, edit_name: Option<&str>) -> String {
    let mut rows = String::new();
    for d in &cfg.proxy_server.dns_domains {
        let servers = d.servers.join(", ");
        rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{}</td><td>{}</td><td><a href="?edit={}" class="edt">编辑</a> <a href="?delete={}" class="del" onclick="return confirm('删除?')">删除</a></td></tr>"#,
            html_escape(&d.name),
            html_escape(d.domains.as_deref().unwrap_or("")),
            html_escape(&servers),
            urlencoding::encode(&d.name),
            urlencoding::encode(&d.name),
        ));
    }
    let form_title = edit_name.map(|_| "编辑解析组").unwrap_or("添加解析组");
    let (form_edit_hidden, form_name_val, form_domains_val, form_servers_val) = if let Some(name) = edit_name {
        let dc = cfg.proxy_server.dns_domains.iter().find(|d| d.name == name);
        let (domains, servers) = dc.map(|d| (d.domains.as_deref().unwrap_or(""), d.servers.join("\n"))).unwrap_or(("", String::new()));
        (
            format!(r#"<input type="hidden" name="action" value="update" /><input type="hidden" name="edit_name" value="{}" />"#, html_escape(name)),
            html_escape(name),
            html_escape(domains),
            html_escape(&servers),
        )
    } else {
        (
            r#"<input type="hidden" name="action" value="add" />"#.to_string(),
            "".to_string(),
            "".to_string(),
            "".to_string(),
        )
    };
    format!(
        r#"<div class="card"><h2>域名解析组</h2><table><tr><th>名称</th><th>domains</th><th>servers</th><th></th></tr>{}</table></div>
<div class="card"><h2>{}</h2><form method="POST" action="/ui/dns">
{}<label>名称</label><input name="name" required value="{}" {} />
<label>domains (一行一个或逗号分隔)</label><textarea name="domains" placeholder="*.example.com">{}</textarea>
<label>servers (一行一个，如 8.8.8.8:53)</label><textarea name="servers" placeholder="8.8.8.8:53">{}</textarea>
<button type="submit">{}</button>
</form></div>"#,
        rows,
        form_title,
        form_edit_hidden,
        form_name_val,
        if edit_name.is_some() { "readonly" } else { "" },
        form_domains_val,
        form_servers_val,
        if edit_name.is_some() { "更新并应用" } else { "添加并应用" }
    )
}

fn page_users(cfg: &Config, edit_name: Option<&str>) -> String {
    let mut rows = String::new();
    for u in &cfg.proxy_server.users {
        rows.push_str(&format!(
            r#"<tr><td>{}</td><td>***</td><td>{}</td><td>{}</td><td><a href="?edit={}" class="edt">编辑</a> <a href="?delete={}" class="del" onclick="return confirm('删除?')">删除</a></td></tr>"#,
            html_escape(&u.name),
            html_escape(u.auth_rules.as_deref().unwrap_or("")),
            if u.is_admin { "是" } else { "否" },
            urlencoding::encode(&u.name),
            urlencoding::encode(&u.name),
        ));
    }
    let form_title = edit_name.map(|_| "编辑用户").unwrap_or("添加用户");
    let (form_edit_hidden, form_name_val, form_auth_rules_val, form_is_admin_checked) = if let Some(name) = edit_name {
        let uc = cfg.proxy_server.users.iter().find(|u| u.name == name);
        let (auth_rules, is_admin) = uc.map(|u| (u.auth_rules.as_deref().unwrap_or(""), u.is_admin)).unwrap_or(("", false));
        (
            format!(r#"<input type="hidden" name="action" value="update" /><input type="hidden" name="edit_name" value="{}" />"#, html_escape(name)),
            html_escape(name),
            html_escape(auth_rules),
            if is_admin { r#" checked="checked""# } else { "" },
        )
    } else {
        (
            r#"<input type="hidden" name="action" value="add" />"#.to_string(),
            "".to_string(),
            "".to_string(),
            "",
        )
    };
    format!(
        r#"<div class="card"><h2>用户列表</h2><table><tr><th>用户名</th><th>密码</th><th>auth_rules</th><th>管理员</th><th></th></tr>{}</table></div>
<div class="card"><h2>{}</h2><form method="POST" action="/ui/users">
{}<label>用户名</label><input name="name" required value="{}" {} />
<label>密码</label><input name="password" type="password" placeholder="{}" {} />
<label>auth_rules (逗号分隔规则名)</label><input name="auth_rules" placeholder="prod, outer" value="{}" />
<label><input type="checkbox" name="is_admin"{} /> 管理员</label><br/>
<button type="submit">{}</button>
</form></div>"#,
        rows,
        form_title,
        form_edit_hidden,
        form_name_val,
        if edit_name.is_some() { "readonly" } else { "" },
        if edit_name.is_some() { "留空不修改" } else { "" },
        if edit_name.is_some() { "" } else { "required" },
        form_auth_rules_val,
        form_is_admin_checked,
        if edit_name.is_some() { "更新并应用" } else { "添加并应用" }
    )
}
