# Bump: crane digest golang:1.27.4
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS builder

WORKDIR /src
# Repo-root build context, as the other mocks; the module imports nothing of c8s.
COPY test/mock-cloud/ ./test/mock-cloud/
RUN CGO_ENABLED=0 go build -C test/mock-cloud -ldflags="-s -w" -o /mock-cloud .

# Bump: crane digest gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=builder /mock-cloud /mock-cloud
ENTRYPOINT ["/mock-cloud"]
