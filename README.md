# p-proxy

单端口代理服务器（HTTP / HTTPS CONNECT / SOCKS5）+ 可选 `ws_proxy` 隧道服务端 + 最小 Web UI。

## 运行

在项目目录下确保有 `config.yaml`：

```powershell
cargo run
```

默认监听：`proxy_server.bind_address:proxy_server.bind_port`（例如 `0.0.0.0:51080`）。

## DNS 回退与直连

当域名未命中 `rules.domains` 时：

- 会按 `dns_domains` 里匹配到的 DNS 服务器进行域名解析
- 拿到 IP 后再按规则进行一次匹配（支持 CIDR/IP 规则）
- 仍未匹配到则 **直连目标地址**（不走上游代理）

## 认证

- **HTTP/HTTPS**：使用 `Proxy-Authorization: Basic ...`（用户名密码来自 `proxy_server.users`）
- **SOCKS5**：当 `allow_anonymous=false` 时会要求用户名/密码

用户的 `auth_rules` 用来限制可用的后端规则（`proxy_server.rules[].name`），`is_admin=true` 放行全部规则。

## 规则匹配与后端

`proxy_server.rules[].domains` 支持：

- `*.example.com`（通配）
- `example.com`（精确）
- `1.2.3.4`（IP）
- `1.2.3.0/24`（CIDR）

`target` 支持：

- `HTTP host:port`：通过上游 HTTP 代理转发（HTTP 请求 + CONNECT 隧道）
- `SOCKS5 host:port`：通过上游 SOCKS5 代理转发（无认证；HTTP 请求与 CONNECT/SOCKS5 入口均支持）
- `ws://...` / `wss://...`：通过 websocket 隧道转发（用于 CONNECT / SOCKS5 隧道）。其中 `{domain}` 会替换为 `host:port`。

转发到上游或直连时会剥离 hop-by-hop 头（如 Connection、Proxy-Authorization、Transfer-Encoding 等），避免连接生命周期被客户端请求头影响。

## WS 代理服务端

当启用：

- `proxy_server.ws_proxy.enable=true`
- `proxy_server.ws_proxy.path=/ws`
- `proxy_server.ws_proxy.token=...`

服务端会提供 websocket 隧道端点：

`/ws?token=...&proxy=host:port`

连接建立后，客户端发来的 **binary frame** 会原样写入 TCP；从 TCP 读到的数据也会以 **binary frame** 发回。

## TLS（仅 UI/WS）

当 `proxy_server.tls_enable=true` 且配置了 `tls_cert_file/tls_key_file` 时，会额外开启一个 **TLS 监听端口**（默认 `bind_port+1`，也可用 `tls_bind_port` 指定），它只服务：

- `web_ui.path`（例如 `/ui`）
- `ws_proxy.path`（例如 `/ws`）

代理端口（`bind_port`）仍保持原有的 HTTP/HTTPS/SOCKS5 行为，不会强制 TLS。

## Web UI

当启用 `proxy_server.web_ui.enable=true`，路径如 `/ui`。

最小 UI 使用 Basic Auth 登录，账号密码取第一个 `is_admin=true` 的用户。

增加的页面：

- `/ui/stats`：按用户统计当天请求量（UTC，内存计数，包含 `anonymous`）
- `/ui/check?host=...`：查看某个 host 会命中哪个规则；若未命中则会尝试 DNS 回退并显示结果，同时对 `HTTP host:port` 上游做一次 TCP 连通性检测
- `/ui/logs`：滚动查看运行日志（读取 `proxy_server.log.path` 最后若干行）

WSS 上游（`wss://...`）连接时**允许不安全证书**（跳过服务端证书校验），便于连接自签名或内网 wss 代理。若规则中配置了 `Host` 头且 URL 里为 IP，会用 `Host` 的主机名替换连接地址（便于 SNI 与 CDN 正确路由）。规则 headers 中的 `Sec-WebSocket-Key`、`Sec-WebSocket-Version` 不会覆盖库生成的握手头。

## 交叉编译（如 aarch64 Linux）

依赖 `rustls` 的默认后端 `aws-lc-rs`，会编译 C 代码，需要**目标平台 C 工具链**。在 Windows 上直接执行：

```powershell
cargo build --release --target aarch64-unknown-linux-gnu
```

会因缺少 `aarch64-linux-gnu-gcc` 而失败。可选做法：

1. **使用 [cross](https://github.com/cross-rs/cross)**（Docker 内带目标工具链）：  
   `cargo install cross` 后执行  
   `cross build --release --target aarch64-unknown-linux-gnu`
2. **在 WSL / Linux 上**安装目标工具链后编译，例如：  
   `sudo apt install gcc-aarch64-linux-gnu`，再执行上述 `cargo build`。
3. **在 aarch64 Linux 本机**上直接编译。


## 性能实测

测试环境：4 核 aarch64 / 3.7GB 内存 / 千兆网卡，转发路径两侧均为回环，100 并发 × 10 次请求，CONNECT 隧道模式。

| 传输量 | pxy 转发 | 直连基准 | 转发效率 |
| --- | --- | --- | --- |
| 1MB × 1000 | 63.4 MB/s | 78.4 MB/s | 81% |
| 10MB × 1000 | 287.4 MB/s | 459.1 MB/s | 63% |
| 100MB × 1000 | 345.3 MB/s | 900.5 MB/s | 38% |

资源占用：

- 大流量峰值 **345 MB/s ≈ 2.76 Gbps**，已是千兆线速的 2.7 倍，实际瓶颈先落在网卡
- CPU 峰值 98%~124%（1.0~1.24 核 / 4 核），单核饱和，不会横向扩展
- 内存：空闲 1.61 MB，100 并发 × 100MB 在途时峰值 **61 MB**
- metrics 开启 vs 关闭：285.2 / 284.9 MB/s，开销 +0.09%，在噪声范围内

结论：

- **千兆内网下 pxy 不是瓶颈**，网卡先满；万兆环境则会先撞 CPU 单核。
- 按每核 278 MB/s 估算，单实例上限约 2.7 Gbps。
- 要突破需引入 `splice` 零拷贝转发路径，把每字节处理成本从约 8.7 cycles/byte 降下来；当前的瓶颈是数据经过用户态拷贝。
- 小对象（1MB 及以下）测得的 63 req/s 主要来自压测端 curl 进程启动开销——同条件直连也只有 78 req/s，转发本身损失约 19%。
