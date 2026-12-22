use anyhow::Context;
use futures_util::{SinkExt, StreamExt};
use hyper::body::Bytes;
use hyper::header::{CONNECTION, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_tungstenite::tungstenite::{handshake::derive_accept_key, protocol::Role};
use hyper_tungstenite::{tungstenite::Message, HyperWebsocket, WebSocketStream};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use http_body_util::{BodyExt, Full};
use std::convert::Infallible;

pub fn is_ws_upgrade(req: &Request<hyper::body::Incoming>) -> bool {
    hyper_tungstenite::is_upgrade_request(req)
}

pub fn websocket_upgrade(
    req: Request<hyper::body::Incoming>,
) -> anyhow::Result<(Response<http_body_util::Full<bytes::Bytes>>, HyperWebsocket)> {
    let (resp, ws) = hyper_tungstenite::upgrade(req, None)?;
    Ok((resp, ws))
}

/// Manual WebSocket upgrade that returns the raw upgraded stream (for same-protocol raw relay).
/// Caller must await `on_upgrade` and then use the stream.
pub fn websocket_upgrade_manual(
    req: Request<hyper::body::Incoming>,
) -> anyhow::Result<(
    Response<Full<Bytes>>,
    hyper::upgrade::OnUpgrade,
)> {
    use hyper_tungstenite::tungstenite::error::ProtocolError;
    let key = req
        .headers()
        .get("Sec-WebSocket-Key")
        .and_then(|v| v.to_str().ok())
        .ok_or(ProtocolError::MissingSecWebSocketKey)?;
    if req.headers().get("Sec-WebSocket-Version").map(|v| v.as_bytes()) != Some(b"13") {
        anyhow::bail!("missing or invalid Sec-WebSocket-Version");
    }
    let accept = derive_accept_key(key.as_bytes());
    let response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Accept", accept)
        .body(Full::from(Bytes::from("switching to websocket protocol")))
        .map_err(|e| anyhow::anyhow!("build response: {}", e))?;
    let on_upgrade = hyper::upgrade::on(req);
    Ok((response, on_upgrade))
}

/// Bridge WebSocket to an existing TCP stream (e.g. from connect_tcp_via_rule).
#[allow(dead_code)]
pub async fn serve_ws_tunnel_with_stream(
    ws: HyperWebsocket,
    tcp: TcpStream,
) -> anyhow::Result<()> {
    let ws = ws.await.context("ws upgrade await")?;
    bridge_ws_to_tcp(ws, tcp).await
}

/// Same as serve_ws_tunnel_with_stream but starting from raw upgraded stream (for manual upgrade path).
pub async fn serve_ws_tunnel_with_stream_from_raw(
    down_stream: TokioIo<hyper::upgrade::Upgraded>,
    tcp: TcpStream,
) -> anyhow::Result<()> {
    let ws = WebSocketStream::from_raw_socket(down_stream, Role::Server, None).await;
    bridge_ws_to_tcp(ws, tcp).await
}

async fn bridge_ws_to_tcp(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    mut tcp: TcpStream,
) -> anyhow::Result<()> {
    let (ws_sink, mut ws_stream) = ws.split();
    let ws_sink = Arc::new(Mutex::new(ws_sink));
    let (mut tr, mut tw) = tcp.split();

    let ws_sink_for_ping = ws_sink.clone();
    let w2t = async move {
        while let Some(msg) = ws_stream.next().await {
            let msg = msg?;
            match msg {
                Message::Binary(b) => tw.write_all(&b).await?,
                Message::Close(_) => break,
                Message::Ping(p) => {
                    let mut sink = ws_sink_for_ping.lock().await;
                    sink.send(Message::Pong(p)).await?;
                }
                Message::Pong(_) | Message::Text(_) | Message::Frame(_) => {}
            }
        }
        anyhow::Ok(())
    };

    let ws_sink_for_tcp = ws_sink.clone();
    let t2w = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = tr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let mut sink = ws_sink_for_tcp.lock().await;
            sink.send(Message::Binary(buf[..n].to_vec())).await?;
        }
        anyhow::Ok(())
    };

    tokio::select! {
        r = w2t => r?,
        r = t2w => r?,
    }
    Ok(())
}

/// 同协议透传：下游与上游均为本服务（ws-proxy 版本一致）时，握手完成后直接底层流双向 copy，不解析/重编码 WS 帧。
/// `down_stream` 为 manual upgrade 得到的原始流（未包装为 WebSocketStream）。
pub async fn serve_ws_tunnel_raw_relay(
    down_stream: TokioIo<hyper::upgrade::Upgraded>,
    mut remote_r: crate::proxy::WsRemoteReader,
    mut remote_w: crate::proxy::WsRemoteWriter,
) -> anyhow::Result<()> {
    let (mut down_r, mut down_w) = tokio::io::split(down_stream);
    let t1 = tokio::spawn(async move { copy(&mut down_r, &mut remote_w).await });
    let t2 = tokio::spawn(async move { copy(&mut remote_r, &mut down_w).await });
    let (a, b) = tokio::join!(t1, t2);
    a.context("raw relay down->up")??;
    b.context("raw relay up->down")??;
    Ok(())
}

/// 客户端 WebSocket 与上游 WS 隧道（binary 帧）双向桥接；用于规则命中且后端为 ws/wss 时。
#[allow(dead_code)]
pub async fn serve_ws_tunnel_with_ws_upstream(
    ws: HyperWebsocket,
    remote_r: crate::proxy::WsRemoteReader,
    remote_w: crate::proxy::WsRemoteWriter,
) -> anyhow::Result<()> {
    let ws = ws.await.context("ws upgrade await")?;
    bridge_ws_to_ws_upstream(ws, remote_r, remote_w).await
}

/// Same as serve_ws_tunnel_with_ws_upstream but starting from raw upgraded stream (for manual upgrade path).
pub async fn serve_ws_tunnel_with_ws_upstream_from_raw(
    down_stream: TokioIo<hyper::upgrade::Upgraded>,
    remote_r: crate::proxy::WsRemoteReader,
    remote_w: crate::proxy::WsRemoteWriter,
) -> anyhow::Result<()> {
    let ws = WebSocketStream::from_raw_socket(down_stream, Role::Server, None).await;
    bridge_ws_to_ws_upstream(ws, remote_r, remote_w).await
}

async fn bridge_ws_to_ws_upstream(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    mut remote_r: crate::proxy::WsRemoteReader,
    remote_w: crate::proxy::WsRemoteWriter,
) -> anyhow::Result<()> {
    let (ws_sink, mut ws_stream) = ws.split();
    let ws_sink = Arc::new(Mutex::new(ws_sink));
    let remote_w = Arc::new(Mutex::new(remote_w));

    let remote_w_w2r = Arc::clone(&remote_w);
    let w2remote = async move {
        while let Some(msg) = ws_stream.next().await {
            let msg = msg?;
            match msg {
                Message::Binary(b) => {
                    let mut w = remote_w_w2r.lock().await;
                    crate::ws_upstream_raw::write_ws_binary_masked_zero(&mut *w, &b).await?;
                }
                Message::Close(_) => break,
                Message::Ping(p) => {
                    let mut w = remote_w_w2r.lock().await;
                    crate::ws_upstream_raw::write_ws_pong(&mut *w, &p).await?;
                }
                Message::Pong(_) | Message::Text(_) | Message::Frame(_) => {}
            }
        }
        anyhow::Ok(())
    };

    let ws_sink_for_remote = ws_sink.clone();
    let remote2w = async move {
        loop {
            match crate::ws_upstream_raw::read_ws_frame_payload(&mut *remote_r).await? {
                Some(crate::ws_upstream_raw::WsFrameResult::Binary(p)) if !p.is_empty() => {
                    let mut sink = ws_sink_for_remote.lock().await;
                    sink.send(Message::Binary(p.into())).await?;
                }
                Some(crate::ws_upstream_raw::WsFrameResult::Ping(p)) => {
                    let mut w = remote_w.lock().await;
                    crate::ws_upstream_raw::write_ws_pong(&mut *w, &p).await?;
                }
                Some(crate::ws_upstream_raw::WsFrameResult::Close) | None => break,
                _ => {}
            }
        }
        anyhow::Ok(())
    };

    tokio::select! {
        r = w2remote => r?,
        r = remote2w => r?,
    }
    Ok(())
}

/// 先按规则匹配；命中则经对应代理协议连目标，未命中则本地直连（调用方已做 allow_direct_access / 白名单校验）。
/// 当 same_protocol_downstream 且上游为 WsProxy 时，做同协议透传：握手完成后底层流双向 copy，不解析 WS 帧。
#[allow(dead_code)]
pub async fn serve_ws_tunnel_via_rule_or_direct(
    ws: HyperWebsocket,
    client_addr: SocketAddr,
    host: String,
    port: u16,
    proxy_target: String,
    chosen_rule: Option<crate::model::Rule>,
    _same_protocol_downstream: bool,
    version: Option<String>,
) -> anyhow::Result<()> {
    if let Some(rule) = chosen_rule {
        tracing::debug!(%client_addr, %proxy_target, rule = %rule.name, "ws tunnel: connecting via rule");
        let version_ref = version.as_deref();
        let stream = crate::proxy::connect_tcp_via_rule(&rule, &host, port, version_ref)
            .await
            .with_context(|| format!("connect via rule to {proxy_target}"))?;
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel: connected via rule, bridging");
        let r = match stream {
            crate::proxy::TunnelStream::Tcp(tcp) => serve_ws_tunnel_with_stream(ws, tcp).await,
            crate::proxy::TunnelStream::Ws(ws_stream) => {
                let (remote_r, remote_w) = ws_stream.into_inner();
                serve_ws_tunnel_with_ws_upstream(ws, remote_r, remote_w).await
            }
        };
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel (via rule) closed");
        r
    } else {
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel: direct connect to target");
        let tcp = TcpStream::connect(&proxy_target)
            .await
            .with_context(|| format!("connect target {proxy_target}"))?;
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel: connected, bridging");
        let r = serve_ws_tunnel_with_stream(ws, tcp).await;
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel closed");
        r
    }
}

/// 使用 manual upgrade 得到的原始流：先连上游，再按 Tcp/Ws 与 same_protocol 选择桥接方式（含同协议透传）。
pub async fn serve_ws_tunnel_via_rule_or_direct_with_upgraded(
    down_stream: TokioIo<hyper::upgrade::Upgraded>,
    client_addr: SocketAddr,
    host: String,
    port: u16,
    proxy_target: String,
    chosen_rule: Option<crate::model::Rule>,
    same_protocol_downstream: bool,
    version: Option<String>,
    connect_ip: Option<std::net::IpAddr>,
) -> anyhow::Result<()> {
    if let Some(rule) = chosen_rule {
        tracing::debug!(%client_addr, %proxy_target, rule = %rule.name, "ws tunnel: connecting via rule");
        let version_ref = version.as_deref();
        let stream = crate::proxy::connect_tcp_via_rule(&rule, &host, port, version_ref)
            .await
            .with_context(|| format!("connect via rule to {proxy_target}"))?;
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel: connected via rule, bridging");
        let r = match stream {
            crate::proxy::TunnelStream::Tcp(tcp) => {
                serve_raw_ws_tunnel_with_tcp(down_stream, tcp).await
            }
            crate::proxy::TunnelStream::Ws(ws_stream) => {
                let (remote_r, remote_w) = ws_stream.into_inner();
                if same_protocol_downstream {
                    tracing::debug!(%client_addr, "ws tunnel: same-protocol raw relay");
                    serve_ws_tunnel_raw_relay(down_stream, remote_r, remote_w).await
                } else {
                    serve_raw_ws_tunnel_with_ws_upstream(down_stream, remote_r, remote_w).await
                }
            }
        };
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel (via rule) closed");
        r
    } else {
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel: direct connect to target");
        let tcp = crate::proxy::connect_direct(&host, port, connect_ip)
            .await
            .with_context(|| format!("connect target {proxy_target}"))?;
        tracing::debug!(%client_addr, %proxy_target, "ws tunnel: connected, bridging");
        serve_ws_tunnel_with_stream_from_raw(down_stream, tcp).await
    }
}


/// 从已 upgrade 的原始流读取首帧 CONNECT：`0x01 | ulen(u16 BE) | target`。
/// 本项目协议里客户端用 mask=0 的 binary 帧发送首帧；读到的是精确一帧，剩余字节留在流中。
pub async fn read_connect_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> anyhow::Result<String> {
    use crate::ws_upstream_raw::{read_ws_frame_payload, WsFrameResult};
    let frame = read_ws_frame_payload(r)
        .await
        .context("read CONNECT frame")?
        .context("connection closed before CONNECT frame")?;
    let buf = match frame {
        WsFrameResult::Binary(b) => b,
        _ => anyhow::bail!("first frame is not a binary CONNECT frame"),
    };
    if buf.len() < 3 || buf[0] != 0x01 {
        anyhow::bail!("invalid CONNECT frame magic");
    }
    let ulen = ((buf[1] as usize) << 8) | buf[2] as usize;
    if ulen == 0 || 3 + ulen > buf.len() {
        anyhow::bail!("CONNECT frame target length invalid: {ulen}");
    }
    let target = std::str::from_utf8(&buf[3..3 + ulen])
        .context("CONNECT target not utf8")?
        .to_string();
    Ok(target)
}

/// 首帧分流结果。
pub enum FirstFrame {
    /// `0x01`：正向代理，目标是 host:port
    Connect(String),
    /// `0x02`：反向隧道控制连接，声明要开放的端口
    Register(crate::reverse::RegisterPayload),
    /// `0x03`：反向隧道数据连接，`node/name#seq`
    ReverseData { key: String, seq: u64 },
}

/// 读首帧并按 magic 分流；`0x02/0x03` 与 `0x01` 共用 `magic | len(u16 BE) | body` 布局。
pub async fn read_first_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> anyhow::Result<FirstFrame> {
    use crate::ws_upstream_raw::{read_ws_frame_payload, WsFrameResult};
    let frame = read_ws_frame_payload(r)
        .await
        .context("read first frame")?
        .context("connection closed before first frame")?;
    let buf = match frame {
        WsFrameResult::Binary(b) => b,
        _ => anyhow::bail!("first frame is not binary"),
    };
    if buf.is_empty() {
        anyhow::bail!("empty first frame");
    }
    let magic = buf[0];
    if magic == 0x01 {
        return Ok(FirstFrame::Connect(read_connect_body(&buf)?));
    }
    if buf.len() < 3 {
        anyhow::bail!("first frame too short for magic {magic:#04x}");
    }
    let blen = ((buf[1] as usize) << 8) | buf[2] as usize;
    if 3 + blen > buf.len() {
        anyhow::bail!("first frame body length invalid: {blen}");
    }
    let body = &buf[3..3 + blen];
    match magic {
        crate::reverse::MAGIC_REGISTER => {
            let payload: crate::reverse::RegisterPayload =
                serde_json::from_slice(body).context("reverse register payload not valid JSON")?;
            Ok(FirstFrame::Register(payload))
        }
        crate::reverse::MAGIC_REVERSE_DATA => {
            let s = std::str::from_utf8(body).context("reverse data key not utf8")?;
            let (key, seq) = s
                .rsplit_once('#')
                .context("reverse data frame missing '#'")?;
            let seq: u64 = seq.parse().context("reverse data seq invalid")?;
            if key.is_empty() {
                anyhow::bail!("reverse data key empty");
            }
            Ok(FirstFrame::ReverseData {
                key: key.to_string(),
                seq,
            })
        }
        other => anyhow::bail!("unknown first frame magic {other:#04x}"),
    }
}

fn read_connect_body(buf: &[u8]) -> anyhow::Result<String> {
    if buf.len() < 3 {
        anyhow::bail!("invalid CONNECT frame magic");
    }
    let ulen = ((buf[1] as usize) << 8) | buf[2] as usize;
    if ulen == 0 || 3 + ulen > buf.len() {
        anyhow::bail!("CONNECT frame target length invalid: {ulen}");
    }
    Ok(std::str::from_utf8(&buf[3..3 + ulen])
        .context("CONNECT target not utf8")?
        .to_string())
}

/// 服务端 raw WS ←→ TCP 目标。二进制帧透传，文本帧做控制，与客户端侧 `bridge_to_ws_upstream` 对称：
///   `FIN:up`   → 半关闭目标写端（继续读目标直到 EOF）
///   `FIN:down` → 目标读完，通知下游
///   `PING`     → 回 `PONG`
/// 服务端用 mask=0 写帧，与被连的 worker / 对端 pxy 保持同一套裸帧格式。
pub async fn serve_raw_ws_tunnel_with_tcp(
    down_stream: TokioIo<hyper::upgrade::Upgraded>,
    tcp: TcpStream,
) -> anyhow::Result<()> {
    let (down_r, down_w) = tokio::io::split(down_stream);
    serve_raw_ws_tunnel_generic(down_r, down_w, tcp).await
}

/// 与 `serve_raw_ws_tunnel_with_tcp` 同语义，但下游是任意读写半流（反向数据通道用）。
/// `tcp` 一侧同样接受任意双向流：`TcpStream`（普通 tcp 端点）或 pty 主设备（exec 端点）。
pub async fn serve_raw_ws_tunnel_generic<R, W, T>(
    mut down_r: R,
    down_w: W,
    tcp: T,
) -> anyhow::Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use crate::ws_upstream_raw::{
        read_ws_frame_payload, write_ws_binary_masked_zero, write_ws_pong, write_ws_text,
        WsFrameResult,
    };

    let down_w = Arc::new(Mutex::new(down_w));
    let (mut tr, mut tw) = tokio::io::split(tcp);

    let dw_up = Arc::clone(&down_w);
    let up = async move {
        loop {
            match read_ws_frame_payload(&mut down_r).await? {
                None | Some(WsFrameResult::Close) => {
                    tracing::debug!("ws tunnel: downstream closed");
                    break;
                }
                Some(WsFrameResult::Binary(b)) => {
                    if !b.is_empty() {
                        if let Err(e) = tw.write_all(&b).await {
                            tracing::debug!(error = %e, "ws tunnel: tcp write failed");
                            return Err(e.into());
                        }
                    }
                }
                Some(WsFrameResult::Text(t)) => {
                    if t == b"FIN:up" {
                        let _ = tw.shutdown().await;
                    } else if t == b"FIN:down" {
                        // 对端 TCP 已读完：不会再有数据帧过来，把 EOF 传给本端并结束写方向。
                        // 不 break 的话 up 会一直挂着等帧，而 peer 侧早已收尾。
                        let _ = tw.shutdown().await;
                        break;
                    } else if t == b"PING" {
                        let mut w = dw_up.lock().await;
                        write_ws_text(&mut *w, b"PONG").await?;
                    } else if t == b"RST" {
                        break;
                    }
                }
                Some(WsFrameResult::Ping(p)) => {
                    let mut w = dw_up.lock().await;
                    write_ws_pong(&mut *w, &p).await?;
                }
                _ => {}
            }
        }
        anyhow::Ok(())
    };

    let dw_dn = Arc::clone(&down_w);
    let dn = async move {
        let mut buf = [0u8; 16 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = match tr.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    tracing::debug!(total, error = %e, "ws tunnel: tcp read failed");
                    return Err(e.into());
                }
            };
            if n == 0 {
                break;
            }
            total += n as u64;
            let mut w = dw_dn.lock().await;
            if let Err(e) = write_ws_binary_masked_zero(&mut *w, &buf[..n]).await {
                tracing::debug!(total, error = %e, "ws tunnel: ws write failed");
                return Err(e.into());
            }
        }
        tracing::debug!(total, "ws tunnel: tcp EOF");
        // 上游读完：告诉下游别再等，并关掉 ws 写方向，让对端 up 立刻收到 Close 而不是干等收尾超时
        let mut w = dw_dn.lock().await;
        // 只发控制帧告知对端，不 shutdown ws 写端：CF 收到 close_notify 会立即断掉整条连接并丢掉
        // 尚未转发的缓冲数据，导致大响应尾部被截断。关闭交给对端（读到 FIN:down 后自行收尾）。
        let _ = write_ws_text(&mut *w, b"FIN:down").await;
        anyhow::Ok(())
    };

    // 一个方向结束不代表整条隧道结束：另一方向可能还有在途数据要写出去。
    // 用 select 拿到"先完成的那一侧"，再给另一侧最多 5 秒收尾，避免尾部数据被 cancel 掉。
    let mut up = Box::pin(up);
    let mut dn = Box::pin(dn);
    match futures_util::future::select(up.as_mut(), dn.as_mut()).await {
        futures_util::future::Either::Left((r, _)) => {
            r?;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(300), dn.as_mut()).await;
        }
        futures_util::future::Either::Right((r, _)) => {
            r?;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(300), up.as_mut()).await;
        }
    }
    Ok(())
}

/// 服务端 raw WS ←→ 上游 raw WS（pxy → pxy 链路）。两端都是裸帧，可用同一套控制语义。
pub async fn serve_raw_ws_tunnel_with_ws_upstream(
    down_stream: TokioIo<hyper::upgrade::Upgraded>,
    remote_r: crate::proxy::WsRemoteReader,
    remote_w: crate::proxy::WsRemoteWriter,
) -> anyhow::Result<()> {
    use crate::ws_upstream_raw::{
        read_ws_frame_payload, write_ws_binary_masked_zero, write_ws_pong, write_ws_text,
        WsFrameResult,
    };

    let (mut down_r, down_w) = tokio::io::split(down_stream);
    let down_w = Arc::new(Mutex::new(down_w));
    let remote_w = Arc::new(Mutex::new(remote_w));
    let mut remote_r = remote_r;

    let rw_up = Arc::clone(&remote_w);
    let up = async move {
        loop {
            match read_ws_frame_payload(&mut down_r).await? {
                None | Some(WsFrameResult::Close) => break,
                Some(WsFrameResult::Binary(b)) => {
                    if !b.is_empty() {
                        let mut w = rw_up.lock().await;
                        write_ws_binary_masked_zero(&mut *w, &b).await?;
                    }
                }
                Some(WsFrameResult::Text(t)) => {
                    let mut w = rw_up.lock().await;
                    if t == b"FIN:up" || t == b"RST" {
                        write_ws_text(&mut *w, &t).await?;
                        if t == b"RST" {
                            break;
                        }
                    } else if t == b"PING" {
                        write_ws_text(&mut *w, b"PING").await?;
                    }
                }
                Some(WsFrameResult::Ping(p)) => {
                    let mut w = rw_up.lock().await;
                    write_ws_pong(&mut *w, &p).await?;
                }
                _ => {}
            }
        }
        anyhow::Ok(())
    };

    let dw_dn = Arc::clone(&down_w);
    let dn = async move {
        loop {
            match read_ws_frame_payload(&mut remote_r).await? {
                None | Some(WsFrameResult::Close) => break,
                Some(WsFrameResult::Binary(b)) => {
                    if !b.is_empty() {
                        let mut w = dw_dn.lock().await;
                        write_ws_binary_masked_zero(&mut *w, &b).await?;
                    }
                }
                Some(WsFrameResult::Text(t)) => {
                    let mut w = dw_dn.lock().await;
                    write_ws_text(&mut *w, &t).await?;
                    if t == b"RST" {
                        break;
                    }
                }
                Some(WsFrameResult::Ping(p)) => {
                    let mut w = dw_dn.lock().await;
                    write_ws_pong(&mut *w, &p).await?;
                }
                _ => {}
            }
        }
        anyhow::Ok(())
    };

    let mut up = Box::pin(up);
    let mut dn = Box::pin(dn);
    match futures_util::future::select(up.as_mut(), dn.as_mut()).await {
        futures_util::future::Either::Left((r, _)) => {
            r?;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(300), dn.as_mut()).await;
        }
        futures_util::future::Either::Right((r, _)) => {
            r?;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(300), up.as_mut()).await;
        }
    }
    Ok(())
}

pub fn parse_query_param(uri: &hyper::Uri, key: &str) -> Option<String> {
    let qs = uri.query().unwrap_or("");
    for kv in qs.split('&') {
        let (k, v) = kv.split_once('=')?;
        if k == key {
            return Some(urlencoding::decode(v).ok()?.into_owned());
        }
    }
    None
}

pub fn plain_response(
    code: StatusCode,
    msg: &str,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, Infallible>> {
    let full = http_body_util::Full::new(bytes::Bytes::from(msg.to_string()));
    Response::builder()
        .status(code)
        .body(full.boxed())
        .unwrap()
}

