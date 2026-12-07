# Bump: crane digest debian:bookworm-slim
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# Bump: a snapshot.debian.org timestamp, then the pinned versions below to
# what that snapshot serves.
ARG DEBIAN_SNAPSHOT=20261206T000000Z

# The base still ships pam, zlib and zstd from before CVE-2025-6020,
# CVE-2026-85091 and CVE-2026-124851. They are pinned to the
# bookworm-security builds so the install fails if the snapshot lacks them.
RUN sed -i "s|^URIs: http://deb.debian.org/\(.*\)|URIs: http://snapshot.debian.org/archive/\1/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && ! grep -q deb.debian.org /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libpam-modules=1.5.2-6+deb12u3 \
        libpam-modules-bin=1.5.2-6+deb12u3 \
        libpam-runtime=1.5.2-6+deb12u3 \
        libpam0g=1.5.2-6+deb12u3 \
        libssl3 \
        libtss2-esys-3.0.2-0 \
        libtss2-tctildr0 \
        libzstd1=1.5.4+dfsg2-5+deb12u1 \
        zlib1g=1:1.2.13.dfsg-1+deb12u1 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /app

COPY build/c8s /app/c8s
RUN chmod +x /app/c8s

ENTRYPOINT ["/app/c8s", "armtls-mesh"]
