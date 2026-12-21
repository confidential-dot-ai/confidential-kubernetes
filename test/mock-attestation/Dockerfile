# Bump: crane digest gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2

# The cloud chart runs the attestation-api image as /attestation-api.
COPY build/mock-attestation /attestation-api

ENTRYPOINT ["/attestation-api"]
