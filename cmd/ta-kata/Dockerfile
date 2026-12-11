# Trust Authority and its attestation API in one image, for a pod under a Kata
# Containers runtime. Both containers run from it, so the agent policy names
# one digest (docs/cloud-ta.md, "Under a Kata Containers runtime").
#
# The attester is .github/build-pins.json's attestation_api_digest: pin-watch
# writes this line and pin-hygiene compares it
# (.github/scripts/chart-attestation-api-digest.sh).
FROM ghcr.io/confidential-dot-ai/attestation-api@sha256:06b02c8b5b03a91287989f3bfa291df243a47b542551e29e979e2b3dc68e67ee AS attester

# Bump: crane digest gcr.io/distroless/cc-debian12:latest
FROM gcr.io/distroless/cc-debian12:latest@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa

# The attester links glibc, libm, libgcc and libcrypto, which the base
# carries, and these four. The TPM transports it loads on demand stay out: a
# Kata guest attests through ConfigFS.
COPY --from=attester \
    /usr/lib/x86_64-linux-gnu/libtss2-esys.so.0 \
    /usr/lib/x86_64-linux-gnu/libtss2-mu.so.0 \
    /usr/lib/x86_64-linux-gnu/libtss2-sys.so.1 \
    /usr/lib/x86_64-linux-gnu/libtss2-tctildr.so.0 \
    /usr/lib/x86_64-linux-gnu/
COPY --from=attester /attestation-api /attestation-api
# Loopback only, and under the image digest: a mounted file would not be.
COPY cmd/ta-kata/attestation-api.toml /etc/attestation-api/config.toml
COPY build/c8s /c8s

ENTRYPOINT ["/c8s", "ta"]
