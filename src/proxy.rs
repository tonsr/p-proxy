use crate::auth::is_rule_allowed;
use crate::model::{CompiledRules, UpstreamTarget};
use anyhow::Context;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::header::{
    HeaderValue, CONNECTION, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use hyper::ext::ReasonPhrase;
use hyper::{Method, Request, Response, StatusCode};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use hyper_util::rt::tokio::TokioIo;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
pub async fn handle_http_request(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    allow_anonymous: bool,
    users: &HashMap<String, crate::model::User>,
    rules: &CompiledRules,
    dns: Option<&crate::dns::DnsManager>,
    stats: Option<&crate::stats::DailyStats>,
    http_enabled: bool,
    https_enabled: bool,
    allow_direct_access: bool,
    direct_policy: Option<&crate::model::DirectAccessPolicy>,
    events: &std::sync::Arc<crate::events::Events>,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    if req.method() == Method::CONNECT {
        if !https_enabled {
            return Ok(simple_response(
                StatusCode::FORBIDDEN,
                "https proxy disabled by config",
            ));
        }
        return handle_connect(
            req,
            client_addr,
            allow_anonymous,
            users,
            rules,
            dns,
            stats,
            allow_direct_access,
            direct_policy,
            events,
        )
        .await;
    }

    // Regular HTTP proxy request (absolute-form usually).
    if !http_enabled {
        return Ok(simple_response(
            StatusCode::FORBIDDEN,
            "http proxy disabled by config",
        ));
    }

    handle_forward_http(
        req,
        client_addr,
        allow_anonymous,
        users,
        rules,
        dns,
        stats,
        allow_direct_access,
        direct_policy,
        events,
    )
    .await
}


/// 上游端点描述（脱敏）：只保留 scheme + host + port，token 一律不落库。
/// 单个上游的脱敏描述。
pub(crate) fn describe_one(target: &UpstreamTarget, host: &str, port: u16) -> String {
    match target {
        UpstreamTarget::HttpProxy { host: h, port: p } => format!("http://{h}:{p}"),
        UpstreamTarget::Socks5Proxy { host: h, port: p } => format!("socks5://{h}:{p}"),
        UpstreamTarget::WsProxy { url_template, .. } => {
            let rendered = url_template.replace("{domain}", &format!("{host}:{port}"));
            crate::events::safe_upstream(&rendered)
        }
    }
}

/// 上游端点的静态标识（不含动态目标），用于指标标签。
/// WsProxy 用 url_template 原文，`{domain}` 占位保留，避免按目标域无限膨胀。
pub(crate) fn static_upstream_label(t: &UpstreamTarget) -> String {
    match t {
        UpstreamTarget::HttpProxy { host, port } => format!("http://{host}:{port}"),
        UpstreamTarget::Socks5Proxy { host, port } => format!("socks5://{host}:{port}"),
        UpstreamTarget::WsProxy { url_template, .. } => url_template.clone(),
    }
}

/// 多上游描述：`a -> b`；空列表表示直连。
pub(crate) fn describe_upstream(
    targets: &[UpstreamTarget],
    host: &str,
    port: u16,
) -> (crate::events::ServerProto, String) {
    use crate::events::ServerProto;
    let first = match targets.first() {
        Some(t) => t,
        None => return (ServerProto::Direct, "DIRECT".to_string()),
    };
    let proto = match first {
        UpstreamTarget::HttpProxy { .. } => ServerProto::HttpProxy,
        UpstreamTarget::Socks5Proxy { .. } => ServerProto::Socks5Proxy,
        UpstreamTarget::WsProxy { .. } => ServerProto::WsProxy,
    };
    let desc = targets
        .iter()
        .map(|t| describe_one(t, host, port))
        .collect::<Vec<_>>()
        .join(" -> ");
    (proto, desc)
}

fn simple_response(code: StatusCode, msg: &str) -> Response<BoxBody<Bytes, Infallible>> {
    let full = Full::new(Bytes::from(msg.to_string()));
    Response::builder().status(code).body(full.boxed()).unwrap()
}

fn proxy_auth_required() -> Response<BoxBody<Bytes, Infallible>> {
    let mut resp = simple_response(StatusCode::PROXY_AUTHENTICATION_REQUIRED, "auth required");
    resp.headers_mut().insert(
        PROXY_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"p-proxy\""),
    );
    resp
}

async fn handle_forward_http(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    allow_anonymous: bool,
    users: &HashMap<String, crate::model::User>,
    rules: &CompiledRules,
    dns: Option<&crate::dns::DnsManager>,
    stats: Option<&crate::stats::DailyStats>,
    allow_direct_access: bool,
    direct_policy: Option<&crate::model::DirectAccessPolicy>,
    events: &std::sync::Arc<crate::events::Events>,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    let proxy_auth = req
        .headers()
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let auth = match crate::auth::authenticate_http(allow_anonymous, proxy_auth, users) {
        Ok(a) => a,
        Err(_) => return Ok(proxy_auth_required()),
    };
    if let Some(s) = stats {
        s.incr(crate::auth::username_for_stats(&auth)).await;
    }

    let (host, port, ip) = infer_destination_for_http(&req)?;
    let mut resolved_ip = ip;
    // 白名单优先直连：命中即跳过规则匹配
    let prefer = prefer_direct(allow_direct_access, direct_policy, &host, port, &mut resolved_ip, dns).await;
    let mut chosen = if prefer { None } else { rules.select_rule(&host, port, resolved_ip) };
    if chosen.is_none() && !prefer {
        if let Some(dns) = dns {
            if let Ok(Some(resolved)) = dns.resolve_ip(&host).await {
                resolved_ip = Some(resolved);
                chosen = rules.select_rule(&host, port, Some(resolved));
            }
        }
    }

    let user_name = match &auth {
        crate::auth::AuthResult::Anonymous => None,
        crate::auth::AuthResult::User(u) => Some(u.name.as_str()),
    };
    let rule_label = chosen
        .as_ref()
        .map(|r| r.name.clone())
        .unwrap_or_else(|| "direct".to_string());
    let targets_cloned: Vec<UpstreamTarget> = chosen
        .as_ref()
        .map(|r| r.targets.clone())
        .unwrap_or_default();
    let (srv_proto, upstream_desc) = describe_upstream(&targets_cloned, &host, port);
    let in_bytes = req
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let mut guard = events.conn(
        client_addr.ip(),
        crate::events::ClientProto::Http,
        srv_proto,
        user_name,
        &rule_label,
        upstream_desc,
        &host,
        port,
    );

    if let Some(rule) = chosen {
        if !is_rule_allowed(&auth, &rule.name) {
            if let Some(g) = guard.as_mut() {
                g.finish_ref(crate::events::Reason::Aborted, 0, 0);
            }
            return Ok(simple_response(StatusCode::FORBIDDEN, "rule not allowed"));
        }
        let res = match rule.primary() {
            UpstreamTarget::HttpProxy { host: up_host, port: up_port } => {
                forward_via_upstream_http_proxy(req, up_host, *up_port).await
            }
            UpstreamTarget::Socks5Proxy { host: up_host, port: up_port } => {
                forward_via_upstream_socks5_proxy(req, up_host, *up_port).await
            }
            UpstreamTarget::WsProxy { .. } => {
                if let Some(g) = guard.as_mut() {
                    g.finish_ref(crate::events::Reason::Aborted, 0, 0);
                }
                return Ok(simple_response(
                    StatusCode::NOT_IMPLEMENTED,
                    "ws upstream only supported for CONNECT/SOCKS5 tunnels",
                ));
            }
        };
        finish_forward(&mut guard, &res, in_bytes);
        return res;
    }

    // No matching rule -> direct connect; 需通过直连开关与直连策略校验
    if !allow_direct_access {
        return Ok(simple_response(
            StatusCode::FORBIDDEN,
            "direct access disabled by config",
        ));
    }
    if !prefer {
        if let Err(reason) = check_direct(direct_policy, &host, port, &mut resolved_ip, dns).await {
            return Ok(simple_response(StatusCode::FORBIDDEN, reason));
        }
    }
    let res = forward_direct_http(req, resolved_ip).await;
    finish_forward(&mut guard, &res, in_bytes);
    res
}

/// 明文 HTTP 转发的一次请求即一个“连接”：成功写 normal，失败写 upstream_err；字节数取 Content-Length（近似）。
fn finish_forward(
    guard: &mut Option<crate::events::ConnGuard>,
    res: &anyhow::Result<Response<BoxBody<Bytes, Infallible>>>,
    in_bytes: u64,
) {
    let out_bytes = match res {
        Ok(resp) => resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0),
        Err(_) => 0,
    };
    if let Some(m) = crate::metrics() {
        m.add_bytes(in_bytes, out_bytes);
    }
    if let Some(g) = guard.as_mut() {
        match res {
            Ok(_) => g.finish_ref(crate::events::Reason::Normal, in_bytes, out_bytes),
            Err(_) => g.finish_ref(crate::events::Reason::UpstreamErr, in_bytes, 0),
        }
    }
}

async fn forward_direct_http(
    req: Request<Incoming>,
    connect_ip: Option<IpAddr>,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    let (mut parts, body) = req.into_parts();
    let bytes = body.collect().await?.to_bytes();

    let (host, port, _ip) = {
        if let Some(auth) = parts.uri.authority() {
            let host = auth.host().to_string();
            let port = auth.port_u16().unwrap_or(80);
            (host.clone(), port, host.parse::<IpAddr>().ok())
        } else if let Some(h) = parts.headers.get(HOST).and_then(|v| v.to_str().ok()) {
            let (h, p) = split_host_port_default(h, 80).unwrap();
            (h.to_string(), p, h.parse::<IpAddr>().ok())
        } else {
            anyhow::bail!("unable to infer destination for direct http");
        }
    };

    strip_hop_by_hop_headers(&mut parts.headers);
    let origin_path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let uri: hyper::Uri = format!("http://{host}:{port}{origin_path}").parse()?;
    let mut out_req = Request::from_parts(parts, Full::new(bytes));
    *out_req.uri_mut() = uri;

    let stream = connect_direct(&host, port, connect_ip).await?;
    let stream = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(stream).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("direct http conn error: {e}");
        }
    });

    let resp = sender.send_request(out_req).await?;
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await?.to_bytes();
    let resp = Response::from_parts(parts, Full::new(bytes));
    Ok(resp.map(|b| b.boxed()))
}

fn infer_destination_for_http(req: &Request<Incoming>) -> anyhow::Result<(String, u16, Option<IpAddr>)> {
    // For proxy requests, destination is usually in absolute-form URI, or in Host header.
    let uri = req.uri();
    if let Some(auth) = uri.authority() {
        let host = auth.host().to_string();
        let port = auth.port_u16().unwrap_or(80);
        let ip = host.parse::<IpAddr>().ok();
        return Ok((host, port, ip));
    }
    if let Some(h) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        if let Some((host, port)) = split_host_port_default(h, 80) {
            let ip = host.parse::<IpAddr>().ok();
            return Ok((host.to_string(), port, ip));
        }
    }
    anyhow::bail!("unable to infer http destination")
}

pub(crate) fn split_host_port_default(s: &str, default_port: u16) -> Option<(&str, u16)> {
    let s = s.trim();
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h, port));
        }
    }
    Some((s, default_port))
}

/// Remove hop-by-hop headers before forwarding to upstream so connection lifecycle is not tied to client.
fn strip_hop_by_hop_headers(headers: &mut hyper::http::HeaderMap) {
    let hop_names = [
        CONNECTION,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ];
    for name in &hop_names {
        headers.remove(name);
    }
}

async fn forward_via_upstream_http_proxy(
    req: Request<Incoming>,
    upstream_host: &str,
    upstream_port: u16,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    let addr = format!("{upstream_host}:{upstream_port}");
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let stream = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(stream).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("upstream http conn error: {e}");
        }
    });

    // Buffer request body to make life simpler (good enough for a first cut).
    let (parts, body) = req.into_parts();
    let bytes = body.collect().await?.to_bytes();
    let mut out_parts = parts;
    strip_hop_by_hop_headers(&mut out_parts.headers);
    let out_req = Request::from_parts(out_parts, Full::new(bytes));

    let resp = sender.send_request(out_req).await?;
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await?.to_bytes();
    let resp = Response::from_parts(parts, Full::new(bytes));
    Ok(resp.map(|b| b.boxed()))
}

async fn forward_via_upstream_socks5_proxy(
    req: Request<Incoming>,
    upstream_host: &str,
    upstream_port: u16,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    // Establish SOCKS5 tunnel to origin, then send origin-form HTTP request.
    let (host, port, _ip) = infer_destination_for_http(&req)?;
    let (mut parts, body) = req.into_parts();
    let bytes = body.collect().await?.to_bytes();

    let origin_path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    strip_hop_by_hop_headers(&mut parts.headers);
    let uri: hyper::Uri = origin_path.parse()?;
    let mut out_req = Request::from_parts(parts, Full::new(bytes));
    *out_req.uri_mut() = uri;

    let stream = crate::socks5_upstream::connect_via_socks5_with_context(
        upstream_host,
        upstream_port,
        &host,
        port,
    )
    .await?;
    let stream = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(stream).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("upstream socks5 http conn error: {e}");
        }
    });

    let resp = sender.send_request(out_req).await?;
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await?.to_bytes();
    let resp = Response::from_parts(parts, Full::new(bytes));
    Ok(resp.map(|b| b.boxed()))
}

/// 白名单优先直连（仅 white 模式且白名单非空）：命中则跳过规则匹配。
pub(crate) async fn prefer_direct(
    allow_direct_access: bool,
    policy: Option<&crate::model::DirectAccessPolicy>,
    host: &str,
    port: u16,
    ip: &mut Option<IpAddr>,
    dns: Option<&crate::dns::DnsManager>,
) -> bool {
    let Some(p) = policy else { return false };
    if !allow_direct_access || !p.whitelist_priority() {
        return false;
    }
    if ip.is_none() {
        if let Some(d) = dns {
            if let Ok(Some(r)) = d.resolve_ip(host).await {
                *ip = Some(r);
            }
        }
    }
    p.hit_whitelist(host, *ip, port)
}

/// 未命中规则、准备本地直连前的校验：white 需命中白名单，black 需未命中黑名单。
pub(crate) async fn check_direct(
    policy: Option<&crate::model::DirectAccessPolicy>,
    host: &str,
    port: u16,
    ip: &mut Option<IpAddr>,
    dns: Option<&crate::dns::DnsManager>,
) -> Result<(), &'static str> {
    let Some(p) = policy else { return Ok(()) };
    if p.is_noop() {
        return Ok(());
    }
    // 先按 dns_domains 命中组解析（决定“走哪家 DNS”）；未命中组再退系统 DNS，
    // 保证黑白名单判定用的 IP 与真实建连目标一致。
    if ip.is_none() {
        if let Some(d) = dns {
            if let Ok(Some(a)) = d.resolve_ip(host).await {
                *ip = Some(a);
            }
        }
    }
    if ip.is_none() {
        if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
            if let Some(sa) = addrs.into_iter().next() {
                tracing::debug!(host, ip = %sa.ip(), "system dns resolved ip for direct access list");
                *ip = Some(sa.ip());
            }
        }
    }
    p.allow_direct(host, *ip, port)
}

async fn handle_connect(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    allow_anonymous: bool,
    users: &HashMap<String, crate::model::User>,
    rules: &CompiledRules,
    dns: Option<&crate::dns::DnsManager>,
    stats: Option<&crate::stats::DailyStats>,
    allow_direct_access: bool,
    direct_policy: Option<&crate::model::DirectAccessPolicy>,
    events: &std::sync::Arc<crate::events::Events>,
) -> anyhow::Result<Response<BoxBody<Bytes, Infallible>>> {
    let proxy_auth = req
        .headers()
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let auth = match crate::auth::authenticate_http(allow_anonymous, proxy_auth, users) {
        Ok(a) => a,
        Err(_) => return Ok(proxy_auth_required()),
    };
    if let Some(s) = stats {
        // Count CONNECT as one request when accepted.
        s.incr(crate::auth::username_for_stats(&auth)).await;
    }

    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .context("missing CONNECT authority")?;
    let (host, port) = parse_connect_authority(&authority)?;
    let mut ip = host.parse::<IpAddr>().ok();

    // 白名单优先直连：命中即跳过规则匹配
    let prefer = prefer_direct(allow_direct_access, direct_policy, &host, port, &mut ip, dns).await;

    // CONNECT supports: rule match -> upstream tunnel, else (after DNS fallback) -> direct tunnel.
    let mut chosen = if prefer { None } else { rules.select_rule(&host, port, ip) };
    if chosen.is_none() && !prefer {
        if let Some(dns) = dns {
            if let Ok(Some(resolved)) = dns.resolve_ip(&host).await {
                ip = Some(resolved);
                chosen = rules.select_rule(&host, port, Some(resolved));
            }
        }
    }

    // 直连前校验：未命中规则且走直连时，检查 allow_direct_access 与直连策略
    if chosen.is_none() {
        if !allow_direct_access {
            return Ok(simple_response(
                StatusCode::FORBIDDEN,
                "direct access disabled by config",
            ));
        }
        if !prefer {
            if let Err(reason) = check_direct(direct_policy, &host, port, &mut ip, dns).await {
                return Ok(simple_response(StatusCode::FORBIDDEN, reason));
            }
        }
    }

    let user_name = match &auth {
        crate::auth::AuthResult::Anonymous => None,
        crate::auth::AuthResult::User(u) => Some(u.name.as_str()),
    };
    let rule_label = chosen
        .as_ref()
        .map(|r| r.name.clone())
        .unwrap_or_else(|| "direct".to_string());
    let host_cloned = host.clone();
    let targets_cloned: Vec<UpstreamTarget> =
        chosen.map(|r| r.targets.clone()).unwrap_or_default();
    // 直连建连用 dns_domains 组解析出的 IP；未命中组则回退系统 DNS
    let ip_for_direct = ip;
    let (srv_proto, upstream_desc) = describe_upstream(&targets_cloned, &host_cloned, port);
    let guard = events.conn(
        client_addr.ip(),
        crate::events::ClientProto::Https,
        srv_proto,
        user_name,
        &rule_label,
        upstream_desc,
        &host_cloned,
        port,
    );
    let wss_ech_ref = targets_cloned.first().and_then(|t| match t {
        UpstreamTarget::WsProxy { wss_ech, .. } => wss_ech.as_ref(),
        _ => None,
    });
    if let Some(rule) = chosen {
        if !is_rule_allowed(&auth, &rule.name) {
            return Ok(simple_response(StatusCode::FORBIDDEN, "rule not allowed"));
        }
    }
    let on_upgrade = hyper::upgrade::on(req);

    // 参考实现：CONNECT 且 WsProxy 时先连上 WSS 再给客户端 200，避免浏览器先发 ClientHello 后长时间等 ServerHello 导致超时。
    if let Some(UpstreamTarget::WsProxy { url_template, headers, .. }) = targets_cloned.first() {
        const WSS_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
        let connect_fut = connect_ws_proxy_upstream(
            &host_cloned,
            port,
            url_template,
            headers,
            wss_ech_ref,
            None,
        );
        let conn_result = match tokio::time::timeout(WSS_CONNECT_TIMEOUT, connect_fut).await {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                tracing::warn!(%client_addr, "wss upstream connect timed out after {:?}", WSS_CONNECT_TIMEOUT);
                Err(anyhow::anyhow!("wss upstream connect timed out"))
            }
        };
        if let Some(m) = crate::metrics() {
            match &conn_result {
                Ok(_) => m.on_upstream_conn(&rule_label, 0, url_template),
                Err(_) => m.on_upstream_err_at(&rule_label, 0, url_template),
            }
        }
        match conn_result {
            Ok((remote_r, remote_w)) => {
                tokio::spawn(async move {
                    match on_upgrade.await {
                        Ok(upgraded) => {
                            let client = TokioIo::new(upgraded);
                            match tunnel_ws_proxy_loop(client, &host_cloned, port, remote_r, remote_w).await {
                                Ok((bi, bo)) => {
                                    if let Some(g) = guard {
                                        g.finish(crate::events::Reason::Normal, bi, bo);
                                    }
                                }
                                Err(e) => {
                                    if let Some(g) = guard {
                                        g.finish(crate::events::Reason::UpstreamErr, 0, 0);
                                    }
                                    tracing::warn!(%client_addr, "tunnel error: {e:#}");
                                }
                            }
                        }
                        Err(e) => {
                            if let Some(g) = guard {
                                g.finish(crate::events::Reason::ClientReset, 0, 0);
                            }
                            tracing::debug!(%client_addr, "upgrade error: {e}");
                        }
                    }
                });
                let full = Full::new(Bytes::new());
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(CONNECTION, "keep-alive")
                    .header(hyper::header::HeaderName::from_static("proxy-agent"), "p-proxy")
                    .body(full.boxed())
                    .unwrap();
                resp.extensions_mut()
                    .insert(ReasonPhrase::from_static(b"Connection Established"));
                return Ok(resp);
            }
            Err(e) => {
                if let Some(g) = guard {
                    g.finish(crate::events::Reason::UpstreamErr, 0, 0);
                }
                tracing::warn!(%client_addr, "wss upstream connect failed: {e:#}");
                return Ok(simple_response(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "upstream wss connect failed [node: {}]",
                        crate::node_name()
                    ),
                ));
            }
        }
    }

    let rule_label_tunnel = rule_label.clone();
    let cursor_tunnel = chosen
        .map(|r| r.cursor.clone())
        .unwrap_or_else(|| std::sync::Arc::new(crate::model::UpstreamCursor::new()));
    tokio::spawn(async move {
        let result = match on_upgrade.await {
            Ok(upgraded) => {
                if !targets_cloned.is_empty() {
                    tunnel_upgraded_stream(
                        upgraded,
                        &host_cloned,
                        port,
                        &targets_cloned,
                        &rule_label_tunnel,
                        &cursor_tunnel,
                    )
                    .await
                } else {
                    tunnel_direct_upgraded_stream(upgraded, &host_cloned, port, ip_for_direct).await
                }
            }
            Err(e) => {
                tracing::debug!("upgrade error: {e}");
                Err(e.into())
            }
        };
        match result {
            Ok((bi, bo)) => {
                if let Some(g) = guard {
                    g.finish(crate::events::Reason::Normal, bi, bo);
                }
            }
            Err(e) => {
                if let Some(g) = guard {
                    g.finish(crate::events::Reason::UpstreamErr, 0, 0);
                }
                tracing::warn!(%client_addr, "tunnel error: {e:#}");
            }
        }
    });

    let full = Full::new(Bytes::new());
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONNECTION, "keep-alive")
        .body(full.boxed())
        .unwrap();
    resp.extensions_mut()
        .insert(ReasonPhrase::from_static(b"Connection Established"));
    Ok(resp)
}

/// 直连建连：优先用 dns_domains 匹配组解析出的 IP（Host/SNI 仍用原域名），
/// 组未命中或建连失败时回退系统 DNS 解析域名。
pub(crate) async fn connect_direct(
    host: &str,
    port: u16,
    ip: Option<IpAddr>,
) -> anyhow::Result<TcpStream> {
    if let Some(ip) = ip {
        match TcpStream::connect(SocketAddr::new(ip, port)).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                tracing::debug!(host, %ip, port, "direct connect via pre-resolved ip");
                return Ok(s);
            }
            Err(e) => {
                tracing::warn!(host, %ip, port, error = %e, "direct connect via dns_domains ip failed, fallback to system dns");
            }
        }
    }
    let s = TcpStream::connect(format!("{host}:{port}")).await?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

async fn tunnel_direct_upgraded_stream(
    upgraded: hyper::upgrade::Upgraded,
    host: &str,
    port: u16,
    connect_ip: Option<IpAddr>,
) -> anyhow::Result<(u64, u64)> {
    let mut client = TokioIo::new(upgraded);
    let mut upstream = connect_direct(host, port, connect_ip).await?;
    let (a, b) = copy_bidirectional(&mut client, &mut upstream).await?;
    if let Some(m) = crate::metrics() { m.add_bytes(a, b); }
    Ok((a, b))
}

fn parse_connect_authority(s: &str) -> anyhow::Result<(String, u16)> {
    let mut parts = s.rsplitn(2, ':');
    let port = parts
        .next()
        .context("missing port")?
        .parse::<u16>()
        .context("invalid port")?;
    let host = parts.next().context("missing host")?.to_string();
    Ok((host, port))
}

/// CONNECT 升级后按序尝试上游：先建连成功，再与客户端桥接；失败即换下一个。
/// 注：WsProxy 在 CONNECT 路径由上游专门的“先连 WSS 再回 200”分支处理，此处跳过。
pub async fn tunnel_upgraded_stream(
    client: hyper::upgrade::Upgraded,
    host: &str,
    port: u16,
    targets: &[UpstreamTarget],
    rule_name: &str,
    cursor: &crate::model::UpstreamCursor,
) -> anyhow::Result<(u64, u64)> {
    let len = targets.len();
    let start = cursor.start_index(len, crate::failover_switch_back());
    let mut errors: Vec<String> = Vec::new();
    for k in 0..len {
        let idx = (start + k) % len;
        let t = &targets[idx];
        if matches!(t, UpstreamTarget::WsProxy { .. }) {
            errors.push(format!("#{} ws: 该路径不参与降级", idx + 1));
            continue;
        }
        let desc = describe_one(t, host, port);
        let to = per_target_connect_timeout(t);
        let conn = match tokio::time::timeout(to, connect_via_one(t, host, port, None, rule_name, idx)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                errors.push(format!("#{} {}: {:#}", idx + 1, desc, e));
                continue;
            }
            Err(_) => {
                errors.push(format!(
                    "#{} {}: connect timeout {}ms",
                    idx + 1,
                    desc,
                    to.as_millis()
                ));
                continue;
            }
        };
        let switched = cursor.on_success(idx);
        if idx > 0 && switched {
            if let Some(m) = crate::metrics() {
                m.on_upstream_fallback();
            }
            tracing::warn!(
                rule = %rule_name,
                chosen = idx + 1,
                upstream = %desc,
                "上游降级：优选不可用，已粘滞到备选"
            );
        }
        return match conn {
            TunnelStream::Tcp(mut tcp) => {
                let mut cli = TokioIo::new(client);
                let (a, b) = copy_bidirectional(&mut cli, &mut tcp).await?;
                Ok((a, b))
            }
            TunnelStream::Ws(_) => anyhow::bail!("internal: ws upstream on tcp tunnel path"),
        };
    }
    anyhow::bail!(
        "全部上游失败 [node: {}] rule={} 尝试 {} 个: {}",
        crate::node_name(),
        rule_name,
        targets.len(),
        errors.join(" | ")
    )
}

pub type WsRemoteReader = Box<dyn tokio::io::AsyncRead + Unpin + Send>;
pub type WsRemoteWriter = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

/// 只建连（TCP + TLS + HTTP upgrade），不发首帧。
/// 返回 `(reader, writer, legacy)`：legacy=true 表示目标已在 URL 里（旧协议），无需首帧。
/// If `version` is Some, adds header "ws-proxy: <version>" for same-protocol relay identification.
pub async fn connect_ws_upstream_raw(
    dest: &str,
    url_template: &str,
    headers: &std::collections::BTreeMap<String, String>,
    wss_ech: Option<&crate::model::WssEchSettings>,
    version: Option<&str>,
) -> anyhow::Result<(WsRemoteReader, WsRemoteWriter, bool)> {
    let url = url_template.replace("{domain}", dest);
    let parsed = url::Url::parse(&url).map_err(|e| anyhow::anyhow!("invalid ws url: {}", e))?;
    // 旧协议（URL query 带 proxy=）由 worker 在 upgrade 阶段直接建连，不发首帧；
    // 新协议（URL 无 proxy，token 走 X-Pxy-Token 头）由首帧 CONNECT 指定目标。
    let legacy_url_proxy = parsed.query_pairs().any(|(k, _)| k == "proxy");
    let ws_host = parsed.host_str().context("url has no host")?;
    let ws_port = parsed.port_or_known_default().unwrap_or(if url.starts_with("wss://") { 443 } else { 80 });
    let path = parsed.path();
    let path_and_query = if path.is_empty() { "/".to_string() } else { path.to_string() };
    let path_and_query = if let Some(q) = parsed.query() {
        format!("{}?{}", path_and_query, q)
    } else {
        path_and_query
    };
    let host_header = headers
        .get("Host")
        .or_else(|| headers.get("host"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let host_header = if host_header.is_empty() {
        format!("{}:{}", ws_host, ws_port)
    } else {
        host_header.to_string()
    };
    let mut headers_with_version = headers.clone();
    if let Some(v) = version {
        headers_with_version.insert("ws-proxy".to_string(), v.to_string());
    }
    let headers_to_use = &headers_with_version;

    if url.starts_with("wss://") {
        let (tls_cfg, tls_sni, tcp_host) = if let Some(ech) = wss_ech {
            let mode = crate::wss_ech::build_ech_mode_from_settings(
                ech.inner_hostname.as_str(),
                ws_port,
                ech.ech_config_file.as_deref(),
                ech.ech_doh_lookup,
                ech.ech_doh_cloudflare,
            )
            .await
            .map_err(|e| {
                tracing::warn!(url = %url, "wss ECH setup failed: {e:#}");
                e
            })?;
            let cfg = crate::tls::rustls_client_config_insecure_ech(mode).map_err(|e| {
                tracing::warn!(url = %url, "wss ECH tls config: {e:#}");
                e
            })?;
            let tcp_host = ech.connect_host.as_deref().unwrap_or(ws_host);
            (cfg, ech.inner_hostname.clone(), tcp_host.to_string())
        } else {
            let host_part = host_header
                .split(':')
                .next()
                .unwrap_or(host_header.as_str())
                .trim()
                .to_string();
            (
                crate::tls::rustls_client_config_insecure(),
                host_part,
                ws_host.to_string(),
            )
        };
        let (r, w) = crate::ws_upstream_raw::connect_wss_raw(
            tcp_host.as_str(),
            ws_port,
            &path_and_query,
            &host_header,
            headers_to_use,
            tls_sni.as_str(),
            tls_cfg,
        )
        .await
        .map_err(|e| {
            tracing::warn!(url = %url, "wss raw upstream failed: {}", e);
            e
        })?;
        Ok((Box::new(r), Box::new(w), legacy_url_proxy))
    } else {
        let (r, w) = crate::ws_upstream_raw::connect_ws_raw(
            ws_host,
            ws_port,
            &path_and_query,
            &host_header,
            headers_to_use,
        )
        .await
        .map_err(|e| {
            tracing::warn!(url = %url, "ws raw upstream failed: {}", e);
            e
        })?;
        Ok((Box::new(r), Box::new(w), legacy_url_proxy))
    }
}

/// 建连 + 预热池 + 首帧：CONNECT 侧统一入口。
pub async fn connect_ws_proxy_upstream(
    host: &str,
    port: u16,
    url_template: &str,
    headers: &std::collections::BTreeMap<String, String>,
    wss_ech: Option<&crate::model::WssEchSettings>,
    version: Option<&str>,
) -> anyhow::Result<(WsRemoteReader, WsRemoteWriter)> {
    let dest = format!("{host}:{port}");
    // 含 {domain} 的模板依赖具体目标，无法预热
    let can_pool = !url_template.contains("{domain}");
    if can_pool {
        let pool = crate::ws_pool::get_pool(url_template, headers, wss_ech, version);
        if let Some(pair) = pool.take(&dest).await {
            tracing::debug!(dest = %dest, "ws pool: hit");
            pool.ensure_filled();
            return Ok(pair);
        }
        pool.ensure_filled();
    }
    let (r, mut w, legacy) =
        connect_ws_upstream_raw(&dest, url_template, headers, wss_ech, version).await?;
    if !legacy {
        let frame = crate::ws_upstream_raw::build_connect_frame(&dest);
        crate::ws_upstream_raw::write_ws_binary_masked_zero(&mut *w, &frame)
            .await
            .map_err(|e| anyhow::anyhow!("send connect frame: {}", e))?;
    }
    Ok((r, w))
}

/// 双向桥接 client <-> ws upstream。
///
/// 控制帧约定（worker 与本端共用）：
/// - 数据一律 binary 帧（掩码 0，零拷贝）
/// - `FIN:up`   client 读端 EOF 时发给上游，表示本方向不再写
/// - `FIN:down` 上游 TCP EOF 时由 worker 发来，本端据此关 client 写端
/// - `PING`/`PONG`  30s 保活（CF 边缘约 100s 空闲回收）
/// - `RST`     立即断开
///
/// 半关闭语义：client EOF 后不立刻收尾，继续等上游把剩余数据读完再结束。
pub async fn bridge_to_ws_upstream<C>(
    client: C,
    mut remote_r: WsRemoteReader,
    remote_w: WsRemoteWriter,
) -> anyhow::Result<(u64, u64)>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    use crate::ws_upstream_raw::{
        read_ws_frame_payload, write_ws_binary_masked_zero, write_ws_pong, write_ws_text,
        WsFrameResult,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(30);

    let remote_w = std::sync::Arc::new(tokio::sync::Mutex::new(remote_w));
    let (mut cr, mut cw) = tokio::io::split(client);
    let up_bytes = std::sync::Arc::new(AtomicU64::new(0));
    let down_bytes = std::sync::Arc::new(AtomicU64::new(0));

    let c2w = {
        let remote_w = std::sync::Arc::clone(&remote_w);
        let up_bytes = std::sync::Arc::clone(&up_bytes);
        async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                let n = cr.read(&mut buf).await?;
                if n == 0 {
                    let mut w = remote_w.lock().await;
                    let _ = write_ws_text(&mut *w, b"FIN:up").await;
                    break;
                }
                up_bytes.fetch_add(n as u64, Ordering::Relaxed);
                let mut w = remote_w.lock().await;
                write_ws_binary_masked_zero(&mut *w, &buf[..n]).await?;
            }
            anyhow::Ok(())
        }
    };

    let w2c = {
        let remote_w = std::sync::Arc::clone(&remote_w);
        let down_bytes = std::sync::Arc::clone(&down_bytes);
        async move {
            let mut hb = tokio::time::interval(KEEPALIVE);
            hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            hb.tick().await;
            loop {
                tokio::select! {
                    _ = hb.tick() => {
                        let mut w = remote_w.lock().await;
                        if write_ws_text(&mut *w, b"PING").await.is_err() { break; }
                    }
                    r = read_ws_frame_payload(&mut *remote_r) => {
                        match r? {
                            Some(WsFrameResult::Binary(p)) if !p.is_empty() => {
                                down_bytes.fetch_add(p.len() as u64, Ordering::Relaxed);
                                cw.write_all(&p).await?;
                            }
                            Some(WsFrameResult::Text(t)) => {
                                if t == b"FIN:down" {
                                    let _ = cw.shutdown().await;
                                    break;
                                }
                            }
                            Some(WsFrameResult::Ping(p)) => {
                                let mut w = remote_w.lock().await;
                                write_ws_pong(&mut *w, &p).await?;
                            }
                            Some(WsFrameResult::Close) | None => break,
                            _ => {}
                        }
                    }
                }
            }
            anyhow::Ok(())
        }
    };

    let mut c2w = Box::pin(c2w);
    let mut w2c = Box::pin(w2c);
    let mut c2w_done = false;
    loop {
        tokio::select! {
            r = &mut c2w, if !c2w_done => { r?; c2w_done = true; }
            r = &mut w2c => { r?; break; }
        }
    }
    Ok((
        up_bytes.load(Ordering::Relaxed),
        down_bytes.load(Ordering::Relaxed),
    ))
}

/// Tunnel client <-> already-connected WSS upstream (so we can overlap WSS connect with CONNECT upgrade).
async fn tunnel_ws_proxy_loop(
    client: TokioIo<hyper::upgrade::Upgraded>,
    _host: &str,
    _port: u16,
    remote_r: WsRemoteReader,
    remote_w: WsRemoteWriter,
) -> anyhow::Result<(u64, u64)> {
    bridge_to_ws_upstream(client, remote_r, remote_w).await
}

async fn tunnel_tcp_to_ws_upstream(
    client: TcpStream,
    remote_r: WsRemoteReader,
    remote_w: WsRemoteWriter,
) -> anyhow::Result<(u64, u64)> {
    bridge_to_ws_upstream(client, remote_r, remote_w).await
}

async fn tunnel_via_http_proxy(
    mut client: TokioIo<hyper::upgrade::Upgraded>,
    host: &str,
    port: u16,
    upstream_host: &str,
    upstream_port: u16,
) -> anyhow::Result<(u64, u64)> {
    let mut upstream = TcpStream::connect(format!("{upstream_host}:{upstream_port}")).await?;
    let _ = upstream.set_nodelay(true);
    let connect_req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    upstream.write_all(connect_req.as_bytes()).await?;
    upstream.flush().await?;

    // Read until end of headers.
    let mut buf = vec![0u8; 4096];
    let mut total = Vec::new();
    loop {
        let n = upstream.read(&mut buf).await?;
        if n == 0 {
            anyhow::bail!("upstream closed during CONNECT");
        }
        total.extend_from_slice(&buf[..n]);
        if total.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if total.len() > 64 * 1024 {
            anyhow::bail!("upstream CONNECT response too large");
        }
    }
    let resp_txt = String::from_utf8_lossy(&total);
    if !resp_txt.starts_with("HTTP/1.1 200") && !resp_txt.starts_with("HTTP/1.0 200") {
        anyhow::bail!("upstream CONNECT failed: {}", resp_txt.lines().next().unwrap_or(""));
    }

    let (a, b) = copy_bidirectional(&mut client, &mut upstream).await?;
    if let Some(m) = crate::metrics() { m.add_bytes(a, b); }
    Ok((a, b))
}

async fn tunnel_via_ws_proxy(
    client: TokioIo<hyper::upgrade::Upgraded>,
    host: &str,
    port: u16,
    url_template: &str,
    headers: &std::collections::BTreeMap<String, String>,
    wss_ech: Option<&crate::model::WssEchSettings>,
) -> anyhow::Result<(u64, u64)> {
    let (remote_r, remote_w) =
        connect_ws_proxy_upstream(host, port, url_template, headers, wss_ech, None).await?;
    tunnel_ws_proxy_loop(client, host, port, remote_r, remote_w).await
}

async fn tunnel_via_socks5_proxy(
    mut client: TokioIo<hyper::upgrade::Upgraded>,
    host: &str,
    port: u16,
    upstream_host: &str,
    upstream_port: u16,
) -> anyhow::Result<(u64, u64)> {
    let mut upstream = crate::socks5_upstream::connect_via_socks5_with_context(
        upstream_host,
        upstream_port,
        host,
        port,
    )
    .await?;
    let (a, b) = copy_bidirectional(&mut client, &mut upstream).await?;
    if let Some(m) = crate::metrics() { m.add_bytes(a, b); }
    Ok((a, b))
}

/// Connect to target_host:target_port via HTTP CONNECT proxy; returns the tunnelled stream.
pub async fn connect_tcp_via_http_proxy(
    upstream_host: &str,
    upstream_port: u16,
    target_host: &str,
    target_port: u16,
) -> anyhow::Result<TcpStream> {
    let mut upstream = TcpStream::connect(format!("{upstream_host}:{upstream_port}")).await?;
    let _ = upstream.set_nodelay(true);
    let connect_req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    upstream.write_all(connect_req.as_bytes()).await?;
    upstream.flush().await?;

    let mut buf = vec![0u8; 4096];
    let mut total = Vec::new();
    loop {
        let n = upstream.read(&mut buf).await?;
        if n == 0 {
            anyhow::bail!("upstream closed during CONNECT");
        }
        total.extend_from_slice(&buf[..n]);
        if total.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if total.len() > 64 * 1024 {
            anyhow::bail!("upstream CONNECT response too large");
        }
    }
    let resp_txt = String::from_utf8_lossy(&total);
    if !resp_txt.starts_with("HTTP/1.1 200") && !resp_txt.starts_with("HTTP/1.0 200") {
        anyhow::bail!("upstream CONNECT failed: {}", resp_txt.lines().next().unwrap_or(""));
    }
    Ok(upstream)
}

/// Stream that can be either a TCP connection or a WS upstream tunnel (both AsyncRead + AsyncWrite).
pub enum TunnelStream {
    Tcp(TcpStream),
    Ws(WsTunnelStream),
}

/// Wraps WS upstream (reader + writer). For TCP tunnel over WS use `TunnelStream::run_tunnel`, not copy_bidirectional.
pub struct WsTunnelStream {
    read: WsRemoteReader,
    write: WsRemoteWriter,
}

impl WsTunnelStream {
    pub fn into_inner(self) -> (WsRemoteReader, WsRemoteWriter) {
        (self.read, self.write)
    }
}

impl AsyncRead for WsTunnelStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for WsTunnelStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TunnelStream::Ws(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TunnelStream::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TunnelStream::Ws(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            TunnelStream::Ws(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TunnelStream::Ws(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl TunnelStream {
    /// 双向桥接：Tcp 直连用 copy_bidirectional；Ws 上游用 WebSocket 帧封装/解析，避免对端收到裸字节报 invalid opcode。
    pub async fn run_tunnel(self, mut client: TcpStream) -> anyhow::Result<()> {
        match self {
            TunnelStream::Tcp(mut tcp) => {
                if let Ok((a, b)) = copy_bidirectional(&mut client, &mut tcp).await {
                    if let Some(m) = crate::metrics() { m.add_bytes(a, b); }
                }
                Ok(())
            }
            TunnelStream::Ws(ws) => {
                let (r, w) = ws.into_inner();
                tunnel_tcp_to_ws_upstream(client, r, w).await.map(|_| ())
            }
        }
    }
}

/// Connect to target_host:target_port via the given rule's upstream (HTTP, SOCKS5, or WS/WSS).
/// For WsProxy, `version` is sent as header "ws-proxy" for same-protocol relay.
/// 单个上游的建连超时：降级场景不能等满 upstream_timeout，否则切备线太慢。
/// TCP 类（http/socks5）取 min(upstream_timeout, 3s)；ws/wss 握手属应用层，仍用 upstream_timeout。
#[inline]
fn per_target_connect_timeout(t: &UpstreamTarget) -> std::time::Duration {
    match t {
        UpstreamTarget::WsProxy { .. } => crate::upstream_timeout(),
        _ => crate::upstream_timeout().min(std::time::Duration::from_secs(3)),
    }
}

pub async fn connect_tcp_via_rule(
    rule: &crate::model::Rule,
    target_host: &str,
    target_port: u16,
    version: Option<&str>,
) -> anyhow::Result<TunnelStream> {
    connect_tcp_via_targets(
        &rule.targets,
        &rule.name,
        &rule.cursor,
        target_host,
        target_port,
        version,
    )
    .await
}

/// 按序尝试多个上游：首个成功即返回，其余为降级备选。
pub async fn connect_tcp_via_targets(
    targets: &[UpstreamTarget],
    rule_name: &str,
    cursor: &crate::model::UpstreamCursor,
    target_host: &str,
    target_port: u16,
    version: Option<&str>,
) -> anyhow::Result<TunnelStream> {
    let len = targets.len();
    let start = cursor.start_index(len, crate::failover_switch_back());
    let mut errors: Vec<String> = Vec::new();
    for k in 0..len {
        let idx = (start + k) % len;
        let t = &targets[idx];
        let desc = describe_one(t, target_host, target_port);
        let to = per_target_connect_timeout(t);
        match tokio::time::timeout(to, connect_via_one(t, target_host, target_port, version, rule_name, idx)).await {
            Ok(Ok(s)) => {
                let switched = cursor.on_success(idx);
                if idx > 0 && switched {
                    if let Some(m) = crate::metrics() {
                        m.on_upstream_fallback();
                    }
                    tracing::warn!(
                        rule = %rule_name,
                        chosen = idx + 1,
                        upstream = %desc,
                        "上游降级：优选不可用，已切换到备选"
                    );
                }
                return Ok(s);
            }
            Ok(Err(e)) => errors.push(format!("#{} {}: {:#}", idx + 1, desc, e)),
            Err(_) => errors.push(format!(
                "#{} {}: connect timeout {}ms",
                idx + 1,
                desc,
                to.as_millis()
            )),
        }
    }
    anyhow::bail!(
        "全部上游失败 [node: {}] rule={} 尝试 {} 个: {}",
        crate::node_name(),
        rule_name,
        targets.len(),
        errors.join(" | ")
    )
}

async fn connect_via_one(
    target: &UpstreamTarget,
    target_host: &str,
    target_port: u16,
    version: Option<&str>,
    rule: &str,
    hop: usize,
) -> anyhow::Result<TunnelStream> {
    // 不在分支里用 `?`，保证失败也能落到下面的打点
    let r: anyhow::Result<TunnelStream> = match target {
        UpstreamTarget::HttpProxy { host: up_host, port: up_port } => {
            connect_tcp_via_http_proxy(up_host, *up_port, target_host, target_port)
                .await
                .map(TunnelStream::Tcp)
        }
        UpstreamTarget::Socks5Proxy { host: up_host, port: up_port } => {
            crate::socks5_upstream::connect_via_socks5_with_context(
                up_host,
                *up_port,
                target_host,
                target_port,
            )
            .await
            .map(TunnelStream::Tcp)
        }
        UpstreamTarget::WsProxy { url_template, headers, wss_ech } => {
            connect_ws_proxy_upstream(
                target_host,
                target_port,
                url_template,
                headers,
                wss_ech.as_ref(),
                version,
            )
            .await
            .map(|(read, write)| TunnelStream::Ws(WsTunnelStream { read, write }))
        }
    };
    if let Some(m) = crate::metrics() {
        let label = static_upstream_label(target);
        match &r {
            Ok(_) => m.on_upstream_conn(rule, hop, &label),
            Err(_) => m.on_upstream_err_at(rule, hop, &label),
        }
    }
    r
}

pub fn ws_proxy_token_ok(req: &Request<Incoming>, expected: &str) -> bool {
    // 1) 自定义头 X-Pxy-Token（推荐，不落 URL 日志）
    if let Some(v) = req.headers().get("x-pxy-token").and_then(|v| v.to_str().ok()) {
        if v.trim() == expected {
            return true;
        }
    }
    // 2) 标准 Authorization: Bearer <token>
    if let Some(a) = req.headers().get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(t) = a.strip_prefix("Bearer ") {
            if t.trim() == expected {
                return true;
            }
        }
    }
    // 3) 兼容旧方式 query 参数
    let qs = req.uri().query().unwrap_or("");
    qs.split('&').any(|kv| kv == format!("token={expected}"))
}

