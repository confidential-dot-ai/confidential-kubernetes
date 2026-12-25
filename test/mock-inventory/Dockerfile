# busybox rather than the sibling mocks' distroless: the lane's readiness probe
# is `test -S` on the inventory socket.
# Bump: crane digest busybox:1.38
FROM busybox:1.38@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5

COPY build/mock-inventory /mock-inventory

ENTRYPOINT ["/mock-inventory"]
