# Bump: crane digest debian:bookworm-slim
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# Bump: a snapshot.debian.org timestamp, then check the installed versions.
ARG DEBIAN_SNAPSHOT=20261206T000000Z

# The base still ships pam, zlib and zstd from before CVE-2025-6020,
# CVE-2026-85091 and CVE-2026-124851, so they are named to pull the
# bookworm-security builds of the snapshot.
RUN sed -i "s|^URIs: http://deb.debian.org/\(.*\)|URIs: http://snapshot.debian.org/archive/\1/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && ! grep -q deb.debian.org /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libpam-modules \
        libpam-modules-bin \
        libpam-runtime \
        libpam0g \
        libssl3 \
        libtss2-esys-3.0.2-0 \
        libtss2-tctildr0 \
        libzstd1 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /app

COPY build/c8s /app/c8s
RUN chmod +x /app/c8s

ENTRYPOINT ["/app/c8s", "armtls-mesh"]
