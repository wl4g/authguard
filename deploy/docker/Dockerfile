ARG RUST_BUILDER_IMAGE=registry.cn-shenzhen.aliyuncs.com/wl4g/rust:1.99.1-slim
ARG DEBIAN_IMAGE=debian:trixie-slim

FROM ${RUST_BUILDER_IMAGE} AS builder
ARG DEBIAN_MIRROR=http://deb.debian.org
# Optional Cargo source replacement (for example an internal or regional mirror).
# Empty keeps the official crates.io registry for general-purpose builds.
ARG CARGO_MIRROR=""
# Consume the proxy bypass list forwarded by the build runner so Cargo reaches
# the configured mirror directly instead of the (often slower) HTTP proxy.
ARG NO_PROXY=""
ARG no_proxy=""
ENV CARGO_HTTP_TIMEOUT=120 \
    CARGO_NET_RETRY=10 \
    CARGO_HTTP_MULTIPLEXING=false
RUN sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends build-essential libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
RUN if [ -n "${CARGO_MIRROR}" ]; then \
      cargo_home="${CARGO_HOME:-/usr/local/cargo}"; \
      mkdir -p "${cargo_home}" \
      && printf '[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "%s"\n' "${CARGO_MIRROR}" > "${cargo_home}/config.toml"; \
    fi
WORKDIR /workspace
COPY rust-toolchain.toml ./
RUN cargo --version
COPY Cargo.toml Cargo.lock ./
COPY src/cmd ./src/cmd
COPY src/common ./src/common
COPY src/authn ./src/authn
COPY src/authz ./src/authz
COPY proto ./proto
COPY migration ./migration
COPY etc ./etc
ARG AUTHGUARD_CARGO_FEATURES=""
ARG CARGO_BUILD_JOBS=2
RUN if [ -d target ] && [ "$(du -sk target | cut -f1)" -gt 20971520 ]; then cargo clean; fi; \
    if [ -n "${AUTHGUARD_CARGO_FEATURES}" ]; then \
      cargo build --locked --release -p authguard-cmd --bin authguard \
        --features "${AUTHGUARD_CARGO_FEATURES}"; \
    else \
      cargo build --locked --release -p authguard-cmd --bin authguard; \
    fi

FROM ${DEBIAN_IMAGE} AS runtime
ARG DEBIAN_MIRROR=http://deb.debian.org
RUN sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3t64 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system nonroot \
    && useradd --system --gid nonroot --no-create-home nonroot
COPY --from=builder --chown=nonroot:nonroot /workspace/target/release/authguard /usr/local/bin/authguard
COPY --from=builder --chown=nonroot:nonroot /workspace/etc/authz /etc/authz
RUN ["/usr/local/bin/authguard", "--version"]
USER nonroot:nonroot
EXPOSE 8080 8081 8082 9090 9091
ENTRYPOINT ["/usr/local/bin/authguard"]
CMD ["authz"]
