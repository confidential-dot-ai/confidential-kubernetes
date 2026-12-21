# Bump: crane digest debian:trixie-slim
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# cryptsetup-bin provides cryptsetup, and dmsetup loads the dm-verity table:
# the two tools the daemon shells out to (internal/cmds/volumed/systemops.go).
# trixie carries cryptsetup 2.7.5, and cryptsetup --shared needs 2.7.4. The
# mount itself is a syscall, so no mount(8) is needed. Distroless cannot carry
# these, which is why volumed has its own image rather than reusing the
# operator image.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        cryptsetup-bin \
        dmsetup \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /app

COPY build/c8s /app/c8s
RUN chmod +x /app/c8s

ENTRYPOINT ["/app/c8s", "volumed"]
