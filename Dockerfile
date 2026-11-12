FROM docker.1ms.run/rust:alpine3.22 AS builder
WORKDIR  /app
COPY .
RUN apk add --no-cache pkgconfig openssl-dev openssl-libs-static gcc musl-dev
RUN export OPENSSL_STATIC="1" && cargo build --release

FROM docker.1ms.run/alpine:latest
COPY --from=builder /app/target/release/p-proxy /app/
COPY --from=builder /app/config.yaml /app/
WORKDIR  /app
CMD ["./pxy"]