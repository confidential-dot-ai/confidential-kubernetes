# Bump: crane digest golang:1.27.4
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS builder

WORKDIR /src
# Repo-root build context, as the other mocks; the module imports nothing of c8s.
COPY test/mock-cloud/ ./test/mock-cloud/
RUN CGO_ENABLED=0 go build -C test/mock-cloud -ldflags="-s -w" -o /mock-cloud .

# Bump: crane digest gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=builder /mock-cloud /mock-cloud
ENTRYPOINT ["/mock-cloud"]
