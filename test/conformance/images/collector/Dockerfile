# The conformance image collector (test/conformance/backends/common.sh's
# image_ref): the answer collector on PATH, in an image no scenario's entry
# names, so that no scenario's write changes what admits it.
# Bump: crane digest python:3.13-alpine
FROM docker.io/library/python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5
COPY --chmod=0755 c8s-collect /usr/local/bin/
