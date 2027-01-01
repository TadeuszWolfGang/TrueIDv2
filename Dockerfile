# syntax=docker/dockerfile:1.7

# sqlx 0.9 requires rustc >= 1.94; keep aligned with local dev (1.95).
ARG RUST_VERSION=1.95.0

FROM rust:${RUST_VERSION}-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    pkg-config \
    libssl-dev \
    binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Dependency-resolution layer (cache-friendly with BuildKit mounts).
COPY Cargo.toml Cargo.lock ./
COPY crates/common/Cargo.toml crates/common/
COPY crates/ingest/Cargo.toml crates/ingest/
COPY crates/adapter-radius/Cargo.toml crates/adapter-radius/
COPY crates/adapter-ad-logs/Cargo.toml crates/adapter-ad-logs/
COPY crates/adapter-dhcp-logs/Cargo.toml crates/adapter-dhcp-logs/
COPY crates/utils/Cargo.toml crates/utils/
COPY crates/agent/Cargo.toml crates/agent/
COPY crates/agent-wire/Cargo.toml crates/agent-wire/
COPY apps/engine/Cargo.toml apps/engine/
COPY apps/cli/Cargo.toml apps/cli/
COPY apps/web/Cargo.toml apps/web/
COPY tests/Cargo.toml tests/

# Workspace path dependencies need minimal targets before `cargo fetch`.
RUN set -eux; \
    mkdir -p \
      crates/common/src crates/ingest/src crates/adapter-radius/src \
      crates/adapter-ad-logs/src crates/adapter-dhcp-logs/src crates/utils/src \
      crates/agent-wire/src crates/agent/src crates/common/benches apps/engine/src apps/cli/src apps/cli/src/bin apps/web/src tests/src; \
    for d in crates/common crates/ingest crates/adapter-radius crates/adapter-ad-logs \
             crates/adapter-dhcp-logs crates/utils crates/agent crates/agent-wire tests; do \
      printf '%s\n' "pub fn _dummy() {}" > "$d/src/lib.rs"; \
    done; \
    printf '%s\n' "fn main() {}" > apps/engine/src/main.rs; \
    printf '%s\n' "fn main() {}" > apps/cli/src/main.rs; \
    printf '%s\n' "fn main() {}" > apps/cli/src/bin/trueid-probe.rs; \
    printf '%s\n' "fn main() {}" > crates/common/benches/ingestion_throughput.rs; \
    printf '%s\n' "fn main() {}" > apps/web/src/main.rs

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo fetch --locked

COPY . .

ARG TARGETARCH
# Cache mounts can be evicted separately from the fetch layer. Refresh the
# locked inputs in this step before frozen metadata reads the entire workspace.
# Build web separately so the engine's rustls ring provider is not unified into it.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    set -eux; \
    cargo fetch --locked; \
    cargo build --release --locked --message-format=json-render-diagnostics -p trueid-engine -p trueid-cli --bin trueid-engine --bin trueid --bin trueid-probe --bin trueid-key > /tmp/server.jsonl; \
    cargo build --release --locked --message-format=json-render-diagnostics -p trueid-web --bin trueid-web > /tmp/web.jsonl; \
    for binary in trueid-engine trueid-web trueid trueid-probe trueid-key; do \
        max_glibc="$(strings "/src/target/release/$binary" | grep -o 'GLIBC_[0-9.]\+' | sort -Vu | tail -n 1)"; \
        echo "Detected max required glibc for $binary: $max_glibc"; \
        test -n "$max_glibc"; \
        dpkg --compare-versions "${max_glibc#GLIBC_}" le "2.36"; \
    done; \
    mkdir -p /out; \
    cp /src/target/release/trueid-engine /out/trueid-engine; \
    cp /src/target/release/trueid /out/trueid; \
    cp /src/target/release/trueid-probe /out/trueid-probe; \
    cp /src/target/release/trueid-key /out/trueid-key; \
    cp /src/target/release/trueid-web /out/trueid-web; \
    python3 -IB scripts/release/linux_notices.py /out --target-arch "$TARGETARCH" --records /tmp > /out/THIRD-PARTY-NOTICES.txt; \
    if [ -f /src/data/oui.csv ]; then cp /src/data/oui.csv /out/oui.csv; else : > /out/oui.csv; fi

# Offline key rotation runs as the host UID. A private checkout (umask 077)
# must still produce executable tools and readable, public SQL migrations.
RUN mkdir -p /runtime-root/usr/local/bin /runtime-root/app/data /runtime-root/app/tls \
    && cp /out/trueid-engine /runtime-root/usr/local/bin/trueid-engine \
    && cp /out/trueid /runtime-root/usr/local/bin/trueid \
    && cp /out/trueid-probe /runtime-root/usr/local/bin/trueid-probe \
    && cp /out/trueid-key /runtime-root/usr/local/bin/trueid-key \
    && cp /out/trueid-web /runtime-root/usr/local/bin/trueid-web \
    && cp -R /src/crates/common/migrations /runtime-root/app/migrations \
    && chmod 0755 /runtime-root/usr/local/bin/* /runtime-root/app/migrations \
    && chmod 0644 /runtime-root/app/migrations/*.sql \
    && cp -R /src/apps/web/assets /runtime-root/app/assets \
    && install -Dm644 /out/THIRD-PARTY-NOTICES.txt /runtime-root/usr/share/doc/trueid/THIRD-PARTY-NOTICES.txt \
    && install -m644 /src/LICENSE /runtime-root/usr/share/doc/trueid/LICENSE \
    && cp /out/oui.csv /runtime-root/app/oui.csv

# Export a standalone Linux installation with the same separately built binaries.
FROM builder AS systemd-bundle
ARG TARGETARCH
RUN ./scripts/package-systemd.sh /out /tmp/trueid-systemd \
    && mkdir /export \
    && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C /tmp -czf "/export/trueid-systemd-linux-${TARGETARCH}.tar.gz" trueid-systemd

FROM scratch AS systemd-package
COPY --from=systemd-bundle /export/ /

# Ship only the files needed by the rustls binaries. Keep the builder and
# systemd packages independent of the container's runtime distribution.
FROM ubuntu:24.04 AS runtime-libs
RUN <<'EOF'
set -eu
apt-get -o APT::Update::Error-Mode=any update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libc6 libgcc-s1 ca-certificates tzdata
# CVE-2026-146838. Refuse an older mirror or cached base image.
dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge 2.39-0ubuntu8.14

case "$(dpkg --print-architecture)" in
    arm64) arch=aarch64-linux-gnu; loader=/lib/ld-linux-aarch64.so.1 ;;
    amd64) arch=x86_64-linux-gnu; loader=/lib64/ld-linux-x86-64.so.2 ;;
    *) echo "Unsupported runtime architecture" >&2; exit 1 ;;
esac
root=/runtime-libs
mkdir -p "$root/lib/$arch" "$root/etc/ssl/certs" "$root/usr/share" "$root/var/lib/dpkg"
cp -L "/lib/$arch/libc.so.6" "/lib/$arch/libm.so.6" "/lib/$arch/libgcc_s.so.1" "$root/lib/$arch/"
install -D "$loader" "$root$loader"
# Trivy identifies Ubuntu using lsb-release. os-release alone is insufficient.
cp -L /etc/os-release /etc/lsb-release "$root/etc/"
cp /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/"
cp -a /usr/share/zoneinfo /usr/share/common-licenses "$root/usr/share/"
ln -s /usr/share/zoneinfo/Etc/UTC "$root/etc/localtime"
printf '%s\n' 'hosts: files dns' 'passwd: files' 'group: files' > "$root/etc/nsswitch.conf"
printf '%s\n' 'nonroot:x:65532:65532::/home/nonroot:/sbin/nologin' > "$root/etc/passwd"
printf '%s\n' 'nonroot:x:65532:' > "$root/etc/group"
install -d -o 65532 -g 65532 "$root/home/nonroot"
install -d -m 1777 "$root/tmp"

# Preserve the package versions and licences for every slice in the final image.
for pkg in base-files libc6 libgcc-s1 ca-certificates tzdata; do
    test -s "/usr/share/doc/$pkg/copyright"
    dpkg-query -s "$pkg"
    echo
    install -Dm644 "/usr/share/doc/$pkg/copyright" "$root/usr/share/doc/$pkg/copyright"
done > "$root/var/lib/dpkg/status"
EOF

FROM scratch AS runtime
WORKDIR /app
COPY --from=runtime-libs /runtime-libs/ /
COPY --from=builder --chown=65532:65532 /runtime-root/ /
USER 65532:65532
ENV HOME=/home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

ENV DATABASE_URL=sqlite:///app/data/net-identity.db?mode=rwc
ENV OUI_CSV_PATH=/app/oui.csv
ENV TRUEID_MIGRATIONS_DIR=/app/migrations
ENV ASSETS_DIR=/app/assets

EXPOSE 1813/udp 5514/udp 5516/udp 5518/udp 3000

CMD ["/usr/local/bin/trueid-engine"]
