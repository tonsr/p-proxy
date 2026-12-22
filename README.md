# p-proxy

**它不是代理工具。它的核心任务是把互相隔离的内网连起来，代理只是它可用的一种武器。**

做法是**借助 WebSocket 完成 TCP 隧道通信**：把一段内网里的服务挂到 ws/wss 连接上，
由对端在本机重新监听出来，于是两边互相看不见的内网就被接成了同一张网——
既能正向穿透（连不出去的一侧去连能出去的一侧），也能反向暴露
（A 声明要开放哪个端口，B 落地监听，访问 B 就等于访问 A 的内网服务）。

在此之上，一个端口同时接受 HTTP / HTTPS CONNECT / SOCKS5 / WebSocket 四种接入形态，
按「目标地址 + 端口」白名单把流量分发到不同的上游跳板（HTTP 代理、SOCKS5 代理、ws/wss 隧道），
把数据库、SSH、Git 这类 TCP 服务以隧道方式挂在同一条规则上。

客户端永远只配一个地址，不再维护一长串节点来回切换。

---

## 能力一览

| 能力 | 说明 |
| --- | --- |
| 多协议单入口 | HTTP 正向代理、HTTPS CONNECT、SOCKS5、WebSocket 隧道，一个端口共存 |
| 目标级白名单路由 | `domains` 支持 `域名` / `*.通配` / `IP` / `CIDR` / `host:port` |
| 三种上游 | `HTTP host:port`、`SOCKS5 host:port`（无认证上游）、`ws://` / `wss://` 隧道（`{domain}` 模板替换） |
| 规则绑定 TCP 隧道 | 规则里声明的 `type: tcp` 端点在本地监听，流量经**这条规则的上游**转发到目标 |
| 反向隧道 | `open-tunnels` 声明本机要开放的端口，ws 服务端那侧落地监听，访问对端端口即回到本机；控制面复用同一条 wss 入口，数据面每条连接独立建一条 ws |
| exec 端点 | `target: exec:<命令>` 在本机 forkpty 拉起进程，连接上来直接就是它的 pty；正向 `tunnels` 和反向 `open-tunnels` 都支持，shell、REPL 这类只认 stdio 的东西不用先装 socat / nc -e 就能挂进隧道（Windows 无 forkpty，该端点不可用；macOS 自动链接 `libutil`） |
| 上游多节点降级 | `target` 逗号分隔多个上游，按序降级；切成备选后粘滞，定期回试首选 |
| 可观测性 | 内置 `/healthz` 回显节点与开关状态，`/metrics` 输出 Prometheus 文本指标 |
| 配置校验 | 热加载前做字段级预校验，错误精确到行列，不允许半写部分生效 |
| WS 服务端 | 自带 `/ws?token=...&proxy=host:port` 端点，供其他节点/终端接入，可多级级联 |
| 网关自连 | 本机的 `ws_proxy` 与本机的 wss 上游规则可以互连，用于本地闭环调试 |
| DNS 分组回退 | 域名未命中规则时按 `dns_domains` 分组解析，拿到 IP 后再匹配一次规则 |
| 直连白名单 | `allow_direct_access` + `direct_access_white_list`，未命中规则的流量按白名单决定放不放行 |
| 用户与出口绑定 | 每个用户用 `auth_rules` 限定只能使用哪些规则，`is_admin` 放行全部 |
| WSS ECH | `wss-ech` 支持加密客户端问候，便于在受限网络里连自建 wss 节点 |
| Web UI | 基本配置 / 规则 / DNS / 用户 / 隧道 / 统计 / 日志 / 命中检查，改完即时生效 |

release 构建下常驻内存十几 MB 量级；启动期内存峰值属于一次性初始化，不是泄漏，见 `docs/MEMORY.md`。

---

## 预编译包

[Releases](https://github.com/tonsr/p-proxy/releases) 页面按平台提供打包好的二进制，解压即用。每个包里含二进制、`README.md`、`LICENSE`、`config.example.yaml`。

| 平台 | 目标三元组 | 说明 |
| --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | glibc 动态，Debian 11+ / Ubuntu 20.04+ |
| Linux aarch64 | `aarch64-unknown-linux-gnu` | 树莓派 4/5、ARM 服务器、香橙派 |
| Linux armv7 | `armv7-unknown-linux-gnueabihf` | 树莓派 2/3 等 glibc 系统 |
| Linux x86_64 静态 | `x86_64-unknown-linux-musl` | 零依赖，任意发行版 / 容器 |
| Linux aarch64 静态 | `aarch64-unknown-linux-musl` | 零依赖，老 ARM 系统 / OpenWrt |
| Linux armv7 静态 | `armv7-unknown-linux-musleabihf` | 零依赖，老式 ARM 盒子和路由器 |
| macOS Apple Silicon | `aarch64-apple-darwin` | M 系列 |
| macOS Intel | `x86_64-apple-darwin` | Intel Mac |
| Windows x86_64 | `x86_64-pc-windows-gnu` | 免安装 exe，无外部运行库依赖 |
| Android arm64 | `aarch64-linux-android` | Termux 里直接跑，见下方说明 |
| Android arm | `armv7-linux-androideabi` | 32 位 Android / 老盒子 |

Linux 提供两套：`*-gnu` 动态链接 glibc，体积小；`*-musl` 完全静态，拷过去就能跑，任何发行版都不挑 glibc 版本。
两者都不需要目标机安装 `libssl-dev`——依赖链里已经没有 OpenSSL。

> musl 静态版的 `getaddrinfo` 不读 `/etc/nsswitch.conf`，与 glibc 行为不同。本项目域名解析走内置 `hickory-resolver`，常规代理与隧道场景不受影响；只有直连白名单里直接写域名（而非 IP）时才可能出现解析差异。

所有平台能力一致：代理与规则分流、TCP 隧道、Web UI、WSS 出口。SSH 终端不在本程序内提供，用系统 ssh 客户端走 TCP 隧道即可。

```bash
# 以 Termux（arm64）为例
tar -xzf p-proxy-android-arm64.tar.gz
cd p-proxy-android-arm64
cp config.example.yaml config.yaml
./p-proxy
```

Android 版要在 Termux 里跑，先 `pkg install tsu` 或直接用 `termux-wake-lock` 防止休眠杀进程；监听 1024 以下端口需要 root。

```bash
# Lime / OpenWrt 类设备请用对应的 Linux 包，不要用 Android 包
```

```bash
# 以 aarch64 为例
tar -xzf p-proxy-aarch64-unknown-linux-gnu.tar.gz
cd p-proxy-aarch64-unknown-linux-gnu
cp config.example.yaml config.yaml
./p-proxy
```

> 二进制只有一份，做服务端还是客户端由 `rules` 里每条规则的 `target` 决定，不需要区分版本。

---

## 快速开始

```powershell
cd F:\git\p-proxy
Copy-Item config.example.yaml config.yaml   # 按需改
cargo run --release
```

默认监听 `proxy_server.bind_address:proxy_server.bind_port`（示例为 `0.0.0.0:51080`）。

客户端配置（任选其一，都指向同一个地址）：

```powershell
# HTTP / HTTPS
$env:HTTP_PROXY  = "http://127.0.0.1:51080"
$env:HTTPS_PROXY = "http://127.0.0.1:51080"

# SOCKS5
curl.exe --socks5-hostname 127.0.0.1:51080 http://10.20.30.40/
```

---

## 配置结构

```yaml
version: '202603161336'          # 带日期版本号；ws-proxy 同协议节点用 version 判断走底层流 relay
proxy_server:
  http_proxy_enable: true
  https_proxy_enable: true        # HTTPS CONNECT
  socks5_proxy_enable: true
  no_tls_enable: true             # bind_port 上开明文监听
  bind_address: 0.0.0.0
  bind_port: 51080

  # ---- 启动期配置：改动必须重启进程，热加载会直接报错拒绝 ----
  node_name: edge-a               # 节点标识，写进上游超时等错误信息
  max_conn: 0                     # 最大并发连接数，0 = 不限
  upstream_timeout_ms: 30000      # 上游建连超时；TCP 类上游单次尝试另有 3s 封顶
  failover_switch_back_secs: 60   # 降级后多少秒回试首选，0 = 永不回切

  # ---- 可观测性（启动期配置）----
  metrics_enable: true            # 采集指标，关闭时全部空转
  prometheus_enable: true         # 暴露 /metrics，依赖 metrics_enable
  metrics_path: /metrics
  healthz_enable: true            # 回显 node/version 与 metrics、log、events 开关状态
  healthz_path: /healthz

  ws_proxy:                       # WS 接入端点（服务端）
    enable: true
    path: /ws
    token: 'change-me'
    rate_limit_per_minute: 10     # 按客户端 IP；0 不限制，超限 429

  web_ui:
    enable: true
    path: /ui

  tls_enable: false               # TLS 只服务 /ui 与 /ws，不影响代理端口
  tls_cert_file: null
  tls_key_file: null
  tls_bind_port: null             # 默认 bind_port + 1

  allow_anonymous: true
  allow_direct_access: true
  direct_access_white_list: []

  log:
    enable: false
    level: info
    path: ./proxy.log
    encoding: json
    rolling: daily                # never / minutely / hourly / daily
    max_files: 7

  users:
    - name: admin
      password: admin
      auth_rules: 'prod,office'   # 逗号分隔，限定可用的 rules[].name
      is_admin: true

  dns_domains:
    - name: intranet
      domains: '*.corp.internal,*.corp.local'
      servers:
        - 10.20.0.53:53

  rules: ...                      # 见下方案例
```

`rules[]` 每一项：

```yaml
- name: <唯一名>
  # 单上游
  target: HTTP 10.20.0.10:8080
  # 多上游：按顺序降级，逗号后跟协议前缀即切分（空格可有可无）
  # target: HTTP 10.20.0.10:8080,SOCKS5 10.20.0.10:1080
  # target: wss://gw.example.net/ws?token=xxx&proxy={domain}
  domains: >                          # 逗号或换行分隔
    *.corp.internal,
    10.20.30.0/24,
    10.20.30.41:5432
  headers:                            # 仅 ws/wss 上游使用
    - 'Host: gw.example.net'
    - 'Accept: */*'
  wss-ech:                            # 可选，仅 wss://
    enable: false
    inner_hostname: gw.example.net
    connect_host: null
    ech_config_file: null
    ech_doh_lookup: false
    ech_doh_cloudflare: false
  tunnels:                   # 可选，规则绑定的隧道端点
    - tunnel_name: pg-tunnel
      name: 生产库
      target: 10.21.5.6:5432
      bind_address: 127.0.0.1:15432
    - tunnel_name: dev-shell
      name: 本机 shell
      target: 'exec:/system/bin/sh -i'   # exec: = 本地拉起进程，不经过任何上游
      bind_address: 127.0.0.1:12222
```

---

## 使用案例

### 案例 1：一个入口打通多套隔离内网

**痛点**：办公区、生产网、测试网、机房各有一套跳板，客户端里存一堆 PROXY / SOCKS5 节点，每次换环境手动切，切错就不通。

**做法**：客户端只留 `127.0.0.1:51080`，切换工作交给网关的规则表。

```yaml
proxy_server:
  bind_address: 0.0.0.0
  bind_port: 51080

  rules:
    - name: office                      # 办公区，走前置 SOCKS5
      target: SOCKS5 10.20.0.10:1080
      domains: 10.20.0.0/24, *.corp.internal

    - name: prod                        # 生产网，走前置 HTTP 代理
      target: HTTP 10.20.0.20:8080
      domains: 10.21.0.0/24, 10.22.5.6:8443

    - name: remote                      # 远端机房，走自建 wss 隧道节点
      target: wss://gw.example.net/ws?token=CHANGE_ME&proxy={domain}
      domains: 172.18.0.0/16, *.farm.internal
```

客户端 `HTTP_PROXY` / `HTTPS_PROXY` / `--socks5-hostname` 全部指向 `127.0.0.1:51080`。之后换环境只是改网关 YAML，或者在 `/ui/rules` 页面上改，终端不用动。

> `{domain}` 会被替换成实际的 `host:port`，拼进上游 WS 端点的 `proxy` 查询参数。

---

### 案例 2：同一台机器不同端口走不同跳板

生产环境里同一个 IP 上，22 端口只对运维网开放、5432 只对数据网开放、443 只对业务网开放。用 `host:port` 精确匹配，不用把一条 IP 拆成多条网段规则。

```yaml
rules:
  - name: prod-ssh
    target: SOCKS5 10.20.0.10:1080
    domains: 10.21.5.6:22

  - name: prod-db
    target: HTTP 10.20.0.20:8080
    domains: 10.21.5.6:5432

  - name: prod-web
    target: SOCKS5 10.20.0.30:1080
    domains: 10.21.5.6:443

  - name: prod-any                 # 兜底：这台机器其它端口统一走一个出口
    target: HTTP 10.20.0.20:8080
    domains: 10.21.5.6
```

`10.21.5.6:22` 这种写法对域名、IP 都成立（例如 `git.corp.internal:30022`）。
注意这里的端口是**客户端实际要连的端口**，不是网关自己的监听端口。

---

### 案例 3：内网域名 + DNS 回退 + 直连白名单

内网域名在系统 DNS 里查不到，需要网关按分组解析，解析出的 IP 再进一次规则匹配。

```yaml
proxy_server:
  dns_domains:
    - name: corp
      domains: '*.corp.internal,*.corp.local'
      servers:
        - 10.20.0.53:53
    - name: farm
      domains: '*.farm.internal'
      servers:
        - 10.31.0.53:53

  allow_direct_access: true
  direct_access_white_list:
    - 10.20.0.0/24                       # 整段，任意端口可直连
    - 192.168.50.7:8443                  # 单 IP 单端口
    - 10.21.0.0/24:[80,443,30000-39999]  # 指定端口 + 端口范围
```

判定顺序：`host` 直接命中规则 → 用 `dns_domains` 解析 → 拿 IP 再命中规则 → 仍未命中则按 `allow_direct_access` + 白名单决定直连还是拒绝。

`allow_direct_access: false` 就是「白名单之外一律不出网」，适合和堡垒机、审计策略对齐。

---

### 案例 4：把数据库 / Git SSH 挂成规则绑定的 TCP 隧道

不用再额外维护 `ssh -L`、frp。隧道端点写在规则里，**流量走这条规则自己的上游 target**。

```yaml
rules:
  - name: prod-db
    target: HTTP 10.20.0.20:8080
    domains: 10.21.5.6:5432
    tunnels:
      - tunnel_name: pg-tunnel
        name: 生产库
        target: 10.21.5.6:5432
        bind_address: 127.0.0.1:15432      # 只给本机用，别写成 0.0.0.0

  - name: prod-git
    target: SOCKS5 10.20.0.10:1080
    domains: git.corp.internal:30022
    tunnels:
      - tunnel_name: git-tunnel
        name: 代码提交
        target: git.corp.internal:30022
        bind_address: 127.0.0.1:30022
```

用法：

```powershell
psql "host=127.0.0.1 port=15432 dbname=app user=app"

# Git over SSH
$env:GIT_SSH_COMMAND = "ssh -p 30022 -o StrictHostKeyChecking=accept-new"
git clone ssh://git@127.0.0.1:30022/app/repo.git
```

要点：

- 隧道不绕开路由，仍然按 `target` 指定的上游转发，「哪条规则能到哪」和「隧道能到哪」是同一套权限；
- 上游建连超时 60 秒；
- `bind_address` 一旦写成 `0.0.0.0`，等于把内网服务直接摊给所有能访问这台机器的人，而且**不经过代理鉴权**。

---

### 案例 5：让内网 41 反向访问豆包云电脑

**痛点**：豆包云电脑只给你出站，没有任何可被访问的入站端口；家里那台 armbian（41）虽然挂着公网域名，
却碰不到云电脑上的任何服务和端口。而云电脑恰恰是**能主动连出去**的那一侧。

**做法**：41 当 ws 服务端，云电脑当客户端，由**云电脑**在规则里声明「我要开放哪个端口」。
41 收到声明后在本地起监听，谁连 41 的这个端口，就等于连到云电脑的那个端口。
配置只写在云电脑侧，41 一行都不用加。

```
云电脑 (ws 客户端)  ──wss──▶  CF / nginx  ──▶  41 (ws 服务端 :1081)
 127.0.0.1:18089                                   127.0.0.1:30023
  （真实服务）  ◀────────── 回转到云电脑 ──────────  （41 上对外监听）
```

云电脑侧 `config.yaml`：

```yaml
proxy_server:
  bind_port: 51090
  node_name: cloud-vm-01

  rules:
    - name: reverse
      target: 'wss://gw.example.net/pxy/ws'     # 41 的 ws 入口（经 CF / nginx）
      headers:
        - 'Host: gw.example.net'
        - 'X-Pxy-Token: CHANGE_ME'              # 与 41 的 ws_proxy.token 一致
        - 'ws-proxy: 202603161336'              # 必须与 41 的 version 完全一致，否则 409
      open-tunnels:
        - tunnel_name: web-tunnel
          name: '开放本地测试页'
          target: 127.0.0.1:18089               # 云电脑上真正要暴露的服务
          registry_address: 127.0.0.1:30023     # 41 上要监听的地址
          type: tcp
        # target 也可以写 exec:<命令>，回连时在该机器上 forkpty 起进程，
        # 不需要对端有任何现成服务：
        # - tunnel_name: cloud-sh
        #   target: 'exec:/bin/bash -i'
        #   registry_address: 127.0.0.1:30024
```

> `target: exec:<命令>` 在**控制连接所在的机器**上拉起进程（也就是跑 pxy 客户端那一侧），
> 对端监听的端口一旦有人连入，回连的数据面就直接对接这个进程的 pty。

41 侧只要 ws 入口开着、token 对得上，`rules` 可以是空的：

```yaml
proxy_server:
  bind_port: 1081
  ws_proxy:
    enable: true
    path: /ws
    token: CHANGE_ME
```

```bash
# 云电脑：启动后自建控制连接，41 立刻开始在 30023 上监听
./p-proxy -c config.yaml

# 41 上验证：拿到的就是云电脑 18089 的响应
curl http://127.0.0.1:30023/
```

要点：

- 控制面复用同一条 wss 入口，不额外起信令服务；数据面每条连接独立建一条 ws（首帧 `0x03` 带 `<node>/<name>#<seq>`）。
- **ws 写端绝不能提前 `shutdown()`**：Cloudflare 收到 close_notify 会立刻掐断整条连接，并把还没转发的缓冲一起丢掉，表现为大响应稳定截断在 800K~1MB。p-proxy 内部只发 `FIN:down` 控制帧、由对端收尾关闭。
- 前面套 nginx 必须 `proxy_buffering off`，并把 `proxy_read_timeout` 放大到小时级（隧道是长连接）。
- 控制连接断了会按 1s→30s 指数退避重连；断线期间新到的连接直接关闭，不排队堆积。

---

### 案例 6：两台网关级联（只有出站，不开入站端口）

A 在一个隔离网里，B 在另一侧。B 只允许出站 443，边界不放任何入站端口：

- A：开 `/ws` 端点，作为接入侧；
- B：规则 target 指向 A 的 wss 端点，B 主动连 A；
- B 侧再开自己的 `/ws`，供更下游的 C 接入。

A 侧：

```yaml
version: '202603161336'
proxy_server:
  ws_proxy:
    enable: true
    path: /ws
    token: 'edge-token'
    rate_limit_per_minute: 20
  tls_enable: true
  tls_cert_file: ./certs/site.crt
  tls_key_file: ./certs/site.key
  tls_bind_port: 443
  web_ui:
    enable: false
```

B 侧：

```yaml
proxy_server:
  rules:
    - name: to-a
      target: wss://gw-a.example.net/ws?token=edge-token&proxy={domain}
      headers:
        - 'Host: gw-a.example.net'
      domains: 10.21.0.0/24
```

链路：`终端 → B(51080) → 规则命中 → 出站 wss → A 的 /ws → A 再按自己的规则走`。
两边 `version` 一致时走底层流 relay，链路更短。`ws_proxy.token` 是接入校验，和 `users` 的账号密码是两套体系。

自连调试：把 B 的 target 写成本机 `wss://127.0.0.1:443/ws?...`，再用 `curl` 从 51080 打一条内网地址，可以完整验证「接入 → 匹配 → 隧道 → 回程」这一整圈。

---

### 案例 7：不同人只能走各自的出口

```yaml
users:
  - name: dev
    password: dev-pass
    auth_rules: 'office,prod-ssh'
    is_admin: false

  - name: dba
    password: dba-pass
    auth_rules: 'prod-db'
    is_admin: false

  - name: admin
    password: '换成强口令'
    is_admin: true            # 放行全部规则
```

- HTTP/HTTPS：`Proxy-Authorization: Basic base64(user:pass)`
- SOCKS5：`allow_anonymous: false` 时要求用户名密码
- 命中不在 `auth_rules` 里的规则 → 拒绝

Web UI 登录用第一个 `is_admin: true` 的账号。

---

### 案例 8：TLS 只保护 Web UI 和 WS 入口

```yaml
proxy_server:
  no_tls_enable: true         # 51080 继续明文，给本机客户端用
  tls_enable: true
  tls_bind_port: 51081
  tls_cert_file: ./certs/site.crt
  tls_key_file: ./certs/site.key
```

TLS 监听端口只服务 `web_ui.path` 与 `ws_proxy.path`，代理端口行为不变。适合「内网明文 + 对外只开加密入口」的部署方式。

---

### 案例 9：把手机上的 shell 挂进隧道（exec 端点）

**痛点**：Android 上想让 p-proxy 代理一个 shell，但 `sh` 不是 TCP 服务。常规做法是先装 socat 或者赌 `nc -e`（多数 Android 的 toybox 编译时砍掉了 `-e`），还得自己处理 pty，否则连上去没有提示符、方向键和 Ctrl-C 全废。

**做法**：`target` 写 `exec:` 前缀，p-proxy 自己 `forkpty` 拉起进程，**不经过任何上游**。

```yaml
rules:
  - name: local-shell
    target: HTTP 127.0.0.1:1          # 占位，exec 端点不使用上游
    tunnels:
      - tunnel_name: android-sh
        name: 手机 shell
        target: 'exec:/system/bin/sh -i'
        bind_address: 127.0.0.1:12222  # 别写 0.0.0.0
```

```bash
# 手机本身（Termux / adb shell 里都行）
./p-proxy
# 另一个终端或 pxy 隧道对端
nc 127.0.0.1 12222
$ tty
/dev/pts/0
$ stty size
40 120
```

拿到的是**真 pty**：有提示符、有回显、行编辑和 Ctrl-C 正常，`winsize` 默认 40×120，`TERM` 会补成 `xterm-256color`。

要点：

- 权限就是你启动 p-proxy 的那个 uid：app 里起就是 app 权限，`su -c` 起就是 root。
- **连接上来就是完整 shell，没有任何认证**。`bind_address` 只能写 `127.0.0.1`，要暴露给别的机器就走反向隧道（`open-tunnels` 的 `target` 填这个本地端口），让端口通过 pxy 的 token / 用户权限体系出去。
- 每条连接拉起一个独立进程，客户端断开或进程退出都会 `SIGHUP` 收尾，并 `waitpid` 回收，不留僵尸。
- 命令行按空白切分，不解析引号；要带空格的参数就写个包装脚本。
- 走**反向隧道**时同样适用，`target: 'exec:/bin/bash -i'` 写在 `open-tunnels` 里即可：
  进程在跑 pxy 客户端那一侧拉起，对端监听的端口一旦有人连入，数据面直接对接这个 pty。
- `exec` 端点给的是 **pty**，pty 默认是 cooked 模式：二进制数据里的 `0x03` / `0x04`
  会被行规程当成信号和 EOF。要传文件先 `stty raw -echo`（实测 raw 下 1MB 二进制 md5 一致）。

---

### 案例 10：手机零安装，把 `/system/bin/sh` 反向交给网关

**痛点**：Android 手机在 4G / 公司 Wi-Fi 后面，只有出站，没有可被连入的端口；手上也没有 socat、
没 root 装的 telnetd、连 `nc -e` 都被 toybox 砍了。但你想从家里那台常开的网关直接进手机的 shell。

**做法**：`open-tunnels` 的 `target` 直接写 `exec:/system/bin/sh -i`。
配置**只写在手机侧**（也就是有出站能力的那一侧），网关只管把 ws 入口开着。
手机连上之后，网关本地立刻开始监听 `registry_address`，谁连这个端口，数据面就回到手机这边 `forkpty`
刚拉起的那个 shell 上。

```
手机 (ws 客户端，只有出站)  ──wss──▶  CF / nginx  ──▶  网关 (ws 服务端 :1081)
  exec:/system/bin/sh -i                              127.0.0.1:10022
   （forkpty 起的真 pty） ◀──── 数据面对接 pty ─────  （网关本地监听）
```

手机侧 `config.yaml`（**全部配置就这一份**，这里只列关键部分，其余字段见 `config.example.yaml`）：

```yaml
proxy_server:
  bind_port: 51900
  node_name: android-phone

  rules:
    - name: to-gateway
      target: 'wss://gw.example.net/pxy/ws'     # 网关的 ws 入口
      headers:
        - 'Host: gw.example.net'
        - 'X-Pxy-Token: CHANGE_ME'              # 与网关 ws_proxy.token 一致
        - 'ws-proxy: 202603161336'              # 必须与网关 version 完全一致
      open-tunnels:
        # exec 端点：不需要手机上跑任何监听服务
        - tunnel_name: phone-sh
          name: '手机 shell（exec）'
          target: 'exec:/system/bin/sh -i'
          registry_address: 127.0.0.1:10022     # 网关侧监听地址
          type: tcp

        # Termux 装了 bash 的话，用登录 shell 体验更好（行编辑 / 补全都在）
        # - tunnel_name: termux-bash
        #   target: 'exec:/data/data/com.termux/files/usr/bin/bash -l'
        #   registry_address: 127.0.0.1:10023
```

网关侧 `rules` 可以留空，只留 ws 入口：

```yaml
proxy_server:
  bind_port: 1081
  ws_proxy:
    enable: true
    path: /ws
    token: CHANGE_ME
```

```bash
# 手机：启动即自动连网关（Termux 里 ./p-proxy，或 adb shell 里 su -c ./p-proxy）
./p-proxy -c config.yaml

# 网关：手机连上后 10022 就出现了
ss -tlnp | grep 10022
printf 'id\nexit\n' | telnet 127.0.0.1 10022     # 没 telnet 就用 nc 127.0.0.1 10022
uid=10123(u0_a123) gid=10123(u0_a123)            # 普通 app 权限
```

`su -c` 起的那次拿到的就是 `uid=0(root)`；同一份配置，权限完全由**你启动 p-proxy 的那个 uid** 决定。

要点：

- **手机上什么都不用装**：不需要 socat、不需要 telnetd、不需要 `nc -e`、不需要 root 起服务，`/system/bin/sh` 本来就在，pty 由 p-proxy 自己 `forkpty` 分配。
- **认证完全交给 ws 入口**：`registry_address` 一旦写到 `0.0.0.0:10022`，网关所在网络里任何人连上就是手机 shell。默认写 `127.0.0.1`，要给别人用就配 token / `users.auth_rules` / 前置 nginx 白名单，别裸奔。
- 每个连接一条独立 ws + 一个独立 shell 进程；断开或 `exit` 后 `SIGHUP` 收尾并 `waitpid` 回收，不留僵尸。
- pty 默认 40×120、`TERM=xterm-256color`；Android 的 toybox `sh` 行编辑比较弱，要方向键回滚历史就换 Termux 的 `bash -l` 或 `mksh`（路径见上面注释）。
- 传文件走这条 pty 前记得 `stty raw -echo`，否则 `0x03`/`0x04` 会被行规程吃掉（实测 raw 下 1MB 二进制 md5 一致）。
- 命令按空白切分、不解析引号，带空格参数的复杂命令写个包装脚本，`target` 指向脚本路径。

---

## 规则匹配的准确语义

- **`rules` 是选路器，不是权限边界**：它只决定「这个目标走不走这条上游」，不做授权。真正的访问控制在上游（带 ACL 的网关/网闸）或 `users.auth_rules`。所以 `target` 是**裸 SOCKS5 / HTTP 代理**（上游不做任何限制）时，`domains` 的粒度就是实际边界，`host:0` 等于该主机的全部端口放行；`target` 是带 ACL 的上游时，`domains` 可以放宽，细分交给上游。
- **优先级 = `rules` 数组顺序**，命中多条时取**下标最小**的那条，不是「写得越精确越优先」。想让精确匹配优先，就把 `host:port` 规则放在网段规则前面。
- 同一个 host 同时命中「域名本身」和「host:port」时，同样按下标最小决定。
- `domains` 分隔符是逗号或换行（分号不是分隔符，写了会被当成字面量）。
- 支持写法：`*.example.com`（含 apex）、`+*.example.com`、`example.com`、`1.2.3.4`、`1.2.3.0/24`、`1.2.3.4:8080`、`name:port`。IPv4 参与匹配，IPv6 目前不参与。
- **`domains` 的端口只支持单个数字**：`host:8080` 有效，`host:0` 表示该 host 的**任意端口**。`host:[80,443]`、`host:30000-39999` 这类端口集/区间写法**不支持**，且会被当成域名精确匹配而静默失效（不报错、不命中）。端口集语法只存在于 `direct_access_white_list`。
- 转发到上游或直连时会剥离 hop-by-hop 头（`Connection`、`Proxy-Authorization`、`Transfer-Encoding` 等）。
- wss 上游**跳过服务端证书校验**（方便连自签名内网节点）；URL 里是 IP、又配了 `Host` 头时，会用 `Host` 的主机名替换连接地址，便于 SNI 与 CDN 路由；`Sec-WebSocket-Key` / `Sec-WebSocket-Version` 不会被 headers 覆盖。
- 上游 SOCKS5 只支持无认证；HTTP 上游支持普通请求与 CONNECT。

---

## Web UI

`web_ui.enable: true` 后访问 `/ui`（Basic Auth，admin 账号）：

| 路径 | 用途 |
| --- | --- |
| `/ui` | 基本配置（监听、WS、UI、日志等），保存即时生效 |
| `/ui/rules` | 规则增删改，立即生效 |
| `/ui/dns` | DNS 分组 |
| `/ui/users` | 用户与 `auth_rules` |
| `/ui/tunnels` | 隧道端点列表 |
| `/ui/stats` | 按用户统计当天请求量（UTC，内存计数） |
| `/ui/logs` | 最近日志（读 `log.path`） |
| `/ui/check?host=10.21.5.6:5432` | 查某个 host 命中哪条规则；未命中会走 DNS 回退，并对 HTTP 上游做一次 TCP 连通性检测 |

排障先看 `/ui/check`，比抓包快。

---

## Web UI

`web_ui.enable: true` 后访问 `/ui`（Basic Auth，第一个 `is_admin=true` 的账号）。四个页面：

| 路径 | 用途 |
| --- | --- |
| `/ui` | 概览：连接数、实时上下行、累计流量、节点信息、规则与降级状态，2 秒刷新 |
| `/ui/config` | 在线编辑 `config.yaml`，保存前完整校验 + 原子写盘 |
| `/ui/stats` | 今日按用户请求量（UTC）与实时连接摘要 |
| `/ui/logs` | 结构化日志：级别着色、level 过滤、关键字搜索、自动刷新 |

数据由 JSON 接口提供，页面本身是纯静态资源：

| 接口 | 说明 |
| --- | --- |
| `GET /ui/api/overview` | 节点、连接、字节、降级、开关状态、规则表 |
| `GET /ui/api/logs?level=&q=&limit=` | 解析后的日志（倒序，最新在前） |
| `GET /ui/api/stats` | 今日按用户请求量 |
| `GET /ui/api/config` | `config.yaml` 原文 |
| `POST /ui/api/config` | 保存（JSON `{"yaml": "..."}`） |

### 外置静态资源

静态页面编译期已内嵌进二进制，单文件分发无需额外目录。若想改 UI 而不重编译：

```yaml
proxy_server:
  web_ui:
    assets_dir: /opt/pxy/www    # 容器内路径；宿主对应 /storage/pxy/www
```

读取顺序是**磁盘优先、缺失回退内嵌**，响应头 `x-asset-source` 会标明 `disk` 还是 `embedded`。
只映射固定的六个文件名，不接受任意路径，天然挡住目录穿越。

---

## 安全须知

按风险从高到低：

1. **隧道 `bind_address` 不要写 `0.0.0.0`**。那等于绕过代理鉴权把内网端口摊出去，还可能占用 443 / 5432 / 22 这类标准端口。
2. **`allow_anonymous: true` + `bind_address: 0.0.0.0`**：任何人不用认证就能接进来。只在可信内网开匿名。
3. **默认口令**：`admin/admin`、示例里的 token，上线前全部换掉。
4. **`tls_enable: false`**：代理端口、UI、WS 全明文，账号和 token 可被抓包。跨不可信链路必须开 TLS，或者放进隧道。
5. **`log.enable: false`**：没有审计记录，出事无法溯源。
6. **wss 上游不校验证书**：等同于接受中间人，只用于你信任的自签名内网节点。

---

## 构建 / 交叉编译 / Docker

```powershell
cargo build --release          # 产物 target/release/p-proxy(.exe)
```

`Cargo.toml` 里 `[profile.dev] opt-level = 1` 是为了压低 debug 启动期内存峰值，生产请始终用 release。

交叉编译 aarch64 Linux 需要目标平台 C 工具链（`rustls` 的 `aws-lc-rs` 后端要编译 C 代码）：

```powershell
cargo install cross
cross build --release --target aarch64-unknown-linux-gnu
```

或在 WSL / Linux 上 `sudo apt install gcc-aarch64-linux-gnu` 后直接 `cargo build --release --target aarch64-unknown-linux-gnu`。

需要现场编译 C/C++ 的依赖只剩两个：`rusqlite(bundled)` 内置 SQLite amalgamation，`aws-lc-rs` 是 rustls 的默认后端。`Cross.toml` 在各目标镜像里补装 `cmake` 就够了，不再有 OpenSSL / zlib 的 sysroot 折腾，也不需要 `--no-default-features`。

CI 的完整矩阵（`.github/workflows/release.yml`）：Linux x86_64 / aarch64 / armv7、macOS Intel / Apple Silicon、Windows x86_64、Android arm64 / arm，打 `v*` tag 时自动汇总挂到 Release。

Docker（镜像内二进制名为 `p-proxy`）：

```powershell
docker build -t p-proxy .
docker run -d --name p-proxy -p 51080:51080 -v ${PWD}/config.yaml:/app/config.yaml:ro p-proxy
```

---

## 性能实测

测试环境：4 核 aarch64 / 3.7GB 内存 / 千兆网卡，转发两侧均为回环，100 并发 × 10 次请求，CONNECT 隧道模式。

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

- **千兆内网下 pxy 不是瓶颈**，网卡先满；万兆环境会先撞 CPU 单核。
- 按每核 278 MB/s 估算，单实例上限约 2.7 Gbps。
- 要突破需引入 `splice` 零拷贝转发路径，把每字节处理成本从约 8.7 cycles/byte 降下来；当前瓶颈是数据经过用户态拷贝。
- 小对象（1MB 及以下）测得的 63 req/s 主要来自压测端 curl 进程启动开销——同条件直连也只有 78 req/s，转发本身损失约 19%。

---

## 事件流（/events）

给外部系统看的状态通道：p-proxy 只负责**推**，不做阈值判断、不发通知。要告警就订阅一层适配器，按钉钉/飞书/Prometheus 等各自协议转发。

**和日志页的分工**：日志页读的是 `log.path` 落盘的 tracing 文件；连接明细（每条连接的 open/close、字节数）由 `events.client` 写 SQLite。这两条都不是事件流，事件流只承载低频的系统状态与聚合指标。

**接入**

```bash
# 头鉴权（服务端适配器）
wscat -c ws://127.0.0.1:1081/events -H "Authorization: Basic $(printf 'admin:admin' | base64)"
# 或 query token（浏览器 WebSocket 没法带头）
wscat -c "ws://127.0.0.1:1081/events?token=admin%3Aadmin"
```

鉴权要求 `is_admin` 用户。连接数由 `events.stream.max_conns` 限制，超出返回 429。

**首帧 hello**：节点身份 + 当前状态快照一次性交底，晚到的订阅者不用等事件就对得上账。

```json
{"v":1,"ts":1796176936214,"type":"hello","event":"stream.open",
 "data":{"schema":1,"node":"home-gw","ver":"0.4.0","boot_id":1796176928,
         "started_at":1796176928,"uptime_secs":8,
         "events":["service.start","service.stop","config.reload","tunnel.up","tunnel.fail","stats.tick"],
         "state":{"rules":1,"active_conns":1,"ws_conns":0,"subscribers":1,
                  "tunnels":[{"key":"outer|snap-test","rule":"outer","bind":"127.0.0.1:20401",
                              "target":"10.0.0.9:17000","status":"listening","error":""}]}}}
```

**后续信封**：只带 `v/ts/type/event/data`。节点名、版本、启动时间、`boot_id` 都在首帧 hello 里给一次，后续消息不重复——重启后通道会断，适配器自己就能感知，不需要每条消息再标一遍身份。

```json
{"v":1,"ts":1796175514337,"type":"state","event":"tunnel.fail","data":{...}}
```

**事件类型**

| type | event | 说明 |
|---|---|---|
| `hello` | `stream.open` | 连接建立，带 schema 版本与事件清单 |
| `system` | `service.start` / `service.stop` | 进程生命周期 |
| `system` | `config.reload` | 配置被保存并热应用，`data.detail` 带规则条数 |
| `state` | `tunnel.up` | 隧道绑定成功，`data` 含 key / bind / target |
| `state` | `tunnel.fail` | 端口冲突或绑定失败，`data.error` 是原始错误 |
| `metric` | `stats.tick` | 每 `interval_secs` 一次：`active_conns`、`ws_conns`、`bytes_in/out`（本区间增量）、`bytes_in_per_s`、`upstream_errors`、`upstream_fallbacks`、`conns_rejected` |
| `lagged` | `stream.lagged` | 客户端消费太慢被跳过，`data.dropped` 为丢弃条数，不重放 |

吞吐曲线直接用 `stats.tick` 的 `bytes_*_per_s`，不用自己算差分。

**行为约束**

- 无订阅者时不序列化、不分配，事件直接丢弃（不回放、不落盘）
- 慢客户端只影响它自己：环形缓冲满了丢旧消息并下发 lagged，绝不反压代理主路径
- 半开连接不会白占名额：连续 3 个心跳周期没有任何上行帧，服务端主动断开
- 事件同时可打一条 tracing（`target=pxy.event`，`events.stream.log`），日志级别由 `log.level` 控制

## 降级与可观测性

**上游降级**：`target` 写多个上游，按顺序尝试；全部失败时错误信息逐条列出每个目标的失败原因。

```yaml
target: HTTP 10.1.1.100:50808, SOCKS5 10.1.1.100:50801
```

- 单次 TCP 建连封顶 3 秒（`min(upstream_timeout_ms, 3000)`），不会让单个坏节点拖住请求；
- 切到备选后**粘滞**，后续请求直接走备选，不再重复撞超时；
- `failover_switch_back_secs` 到期后回试首选，成功则切回，失败则继续粘滞。

**指标**：`/metrics` 输出 Prometheus 文本格式，前缀 `pproxy_`，带 `node="<node_name>"` 标签。

| 指标 | 含义 |
| --- | --- |
| `pproxy_connections_total` | 累计接入连接数 |
| `pproxy_connections_active` | 当前活跃连接数 |
| `pproxy_bytes_in_total` / `pproxy_bytes_out_total` | 累计上下行字节 |
| `pproxy_upstream_errors_total` | 上游建连/转发失败次数 |
| `pproxy_auth_failures_total` | 鉴权失败次数 |
| `pproxy_connections_rejected_total` | 触发 `max_conn` 被拒的连接数 |
| `pproxy_upstream_fallback_total` | 降级切换次数（只计真实切换，不按请求计） |

**健康检查**：`/healthz` 不鉴权，返回当前节点名、版本与三个功能开关状态：

```json
{"status":"ok","node":"edge-a","version":"202603161336","metrics":"on","log":"off","events":"on"}
```

`log`/`metrics`/`events` 为 off 时启动日志会强制打 WARN（不受 `log.enable` 控制），避免默默失去审计能力。

---

## 合规声明

本项目面向**企业内部互相隔离的网络之间按需连通、开发与运维跳板**这类场景。

- 仓库内示例一律使用私有地址与占位域名，**不提供任何境外节点、订阅或跨境访问配置**；
- 技术上它具备构建任意跨网链路的能力，但本项目不为此提供支持，也不接受把项目用于规避网络管理、跨境违规访问的用途；
- 使用者需自行遵守所在地法律法规与所属组织的网络管理规定，一切使用后果由使用者承担。

---

## License

[MIT](LICENSE)。可自由使用、修改、分发、商用，可闭源衍生，**无回贡义务**；允许借助 AI / 大模型 / 代码助手参与二次开发，产出的代码权利归你。
唯一要求：保留版权声明与许可声明。

Copyright (c) 2026 tonsr · [github.com/tonsr](https://github.com/tonsr) · ak48159@qq.com
