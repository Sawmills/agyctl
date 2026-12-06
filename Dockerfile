# syntax=docker/dockerfile:1.7

FROM rust:1.89-bookworm AS builder
WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --bin agyctl-central

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10001 -m -s /usr/sbin/nologin agyctl
COPY --from=builder /build/target/release/agyctl-central /usr/local/bin/agyctl-central
USER 10001:10001
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/agyctl-central"]
