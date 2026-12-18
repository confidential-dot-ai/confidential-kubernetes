# Bump: crane digest golang:1.27.4
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS builder

WORKDIR /src
# Repo-root build context (the module replaces c8s => ../..); #13's .dockerignore must keep these paths.
COPY go.mod go.sum ./
COPY pkg/ ./pkg/
COPY internal/certrefresh/ ./internal/certrefresh/
COPY internal/readutil/ ./internal/readutil/
COPY internal/strictjson/ ./internal/strictjson/
COPY test/mock-ta/ ./test/mock-ta/
RUN CGO_ENABLED=0 go build -C test/mock-ta -ldflags="-s -w" -o /mock-ta .

# Bump: crane digest gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=builder /mock-ta /mock-ta
ENTRYPOINT ["/mock-ta"]
