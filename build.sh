#!/bin/sh
# pxy 容器化构建 / 发布脚本（不动宿主工具链，全部在常驻编译容器里跑）
#   容器：pxy-build（rust:alpine 常驻，已装 openssl-dev/openssl-libs-static/gcc/musl-dev）
#   源码：宿主 /media/storage/p-proxy  <-> 容器 /root/src
#   缓存：宿主 /media/storage/build/cache/cargo-home <-> 容器 /root/.cargo
#   产物：target/release/p-proxy（静态 aarch64-musl） -> /storage/pxy/pxy -> 重启 pxy
#
# 用法： build.sh check    # 秒级语法/类型门禁（cargo check）
#        build.sh build    # release 构建（thin LTO，约 9 分钟）
#        build.sh fast     # 关 LTO 的构建，产物 target-fast/release/p-proxy（迭代用）
#        build.sh deploy   # 构建 + 备份 + 替换 /storage/pxy/pxy + 重启容器 + 探活
set -eu
SRC=/media/storage/p-proxy
DEPLOY=/storage/pxy
CTR=pxy-build
BIN_TARGET=${BIN_TARGET:-/root/src/target/release/p-proxy}

ensure_ctr() {
  podman container exists "$CTR" 2>/dev/null || {
    podman run -d --name "$CTR" \
      -v "$SRC":/root/src -v /media/storage/build/cache/cargo-home:/root/.cargo \
      -w /root/src -e OPENSSL_STATIC=1 -e OPENSSL_DIR=/usr -e PKG_CONFIG_ALL_STATIC=1 \
      docker.1ms.run/library/rust:alpine sleep infinity >/dev/null
    podman exec "$CTR" sh -c 'apk add --no-cache pkgconfig openssl-dev openssl-libs-static gcc musl-dev >/dev/null'
  }
  podman container running "$CTR" 2>/dev/null || podman start "$CTR" >/dev/null
}

case "${1:-}" in
  start)  ensure_ctr; podman ps --format '{{.Names}} {{.Status}}' | grep "$CTR" ;;
  check)  ensure_ctr; podman exec "$CTR" sh -c 'cd /root/src && cargo check 2>&1 | tail -5' ;;
  build)  ensure_ctr; podman exec "$CTR" sh -c 'cd /root/src && cargo build --release 2>&1 | tail -5' ;;
  fast)   ensure_ctr; podman exec -e CARGO_PROFILE_RELEASE_LTO=false -e CARGO_TARGET_DIR=/root/src/target-fast \
            "$CTR" sh -c 'cd /root/src && cargo build --release 2>&1 | tail -5'
          BIN_TARGET=/root/src/target-fast/release/p-proxy ;;
  deploy) ensure_ctr
          podman exec "$CTR" sh -c 'cd /root/src && cargo build --release 2>&1 | tail -5'
          TS=$(date +%Y%m%d%H%M)
          cp -p "$DEPLOY/pxy" "$DEPLOY/pxy.bak.$TS"
          podman cp "$CTR:$BIN_TARGET" "$DEPLOY/pxy.new"
          chmod 755 "$DEPLOY/pxy.new" && mv "$DEPLOY/pxy.new" "$DEPLOY/pxy"
          podman restart pxy >/dev/null
          sleep 4
          podman ps --format '{{.Names}} {{.Status}}' | grep '^pxy '
          curl -s -m 5 --noproxy '*' -o /dev/null -w "ui=%{http_code}\n" http://127.0.0.1:1081/ui ;;
  *) echo "用法: $0 {start|check|build|fast|deploy}"; exit 1 ;;
esac
