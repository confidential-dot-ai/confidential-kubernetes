# armtls-dial

A mesh peer the conformance step definitions drive. A static binary on
`PATH` in the suite's `mesh-dialer` image
([`images/mesh-dialer`](../../images/mesh-dialer/Dockerfile)), it runs in a
pod that idles on `sleep 3600`, through `kubectl exec` or the backend's
agent: it dials a member pod's application address over TLS 1.3 negotiating
`c8s-mesh/1`, presents the client certificate the scenario chose, sends one
HTTP GET and prints a JSON report.

The scenarios test the endpoint's verification of *its peer*, so the tool
**does not verify the server's certificate**. It is not a client anyone
should trust; it exists to present certificates a well-behaved c8s peer
cannot: a copied leaf, a self-signed certificate, or a leaf issued by another
CA.

## CLI

```
armtls-dial [flags] <pod-ip:port>
  --mesh                      dial <pod-ip:port> as a mesh peer using ALPN c8s-mesh/1 (default true; kept until conformance-images.yml republishes mesh-dialer and common.sh pins the new digest)
  --cert FILE --key FILE      present this PEM chain and key (get-cert writes the leaf issued by the Trust Authority)
  --self-signed               mint a plain P-256 self-signed leaf with no attestation extension
  --foreign-ca                present a leaf signed by a throwaway CA, sent along with it: the leaf a peer with its own mesh CA would present
  --timeout DUR               dial, handshake and read timeout (default 10s)
```

The member pod's packet rules redirect the connection to its mesh endpoint,
which reads the original destination from the redirect and requires peers to
negotiate `c8s-mesh/1`. The tool requires `c8s-mesh/1` during the TLS
handshake and sends the HTTP request directly afterwards.

Exactly one of `--cert/--key`, `--self-signed` or `--foreign-ca` is required.
`--self-signed` presents a plain non-armTLS self-signed leaf with both key
usages and no attestation extension so the mesh endpoint's chain path refuses
it as a peer that is not a mesh member; evidence-path certificates are out of
scope for this tool. The `--foreign-ca` leaf carries both mesh key usages and
a well-formed workload-instance extension, so a verifier can refuse it only for
its chain.

## Report

One JSON object on stdout:

```
{"tls": true|false, "error": "<message or empty>", "bytes": <application bytes received>, "status": <HTTP status parsed from the reply, 0 if none>, "body": "<response body, at most 4 KiB>"}
```

`tls` is true once the TLS handshake returned without error; a connection
refused, a dial or handshake timeout, a missing `c8s-mesh/1` ALPN, or a
handshake the server fails leave it false. After the
TLS handshake the tool writes `GET / HTTP/1.0` with `Connection: close`, and
reads until EOF or the timeout. In TLS 1.3 the client finishes first, so an
endpoint that rejects the client certificate alerts on the client's first
read, after the handshake returned: `bytes` is therefore 0 whenever an alert
or EOF arrives before any application byte, with `error` naming it. A rejected
certificate reads `remote error: tls: bad certificate`; an endpoint that
accepted the certificate but refused or could not reach the application closes
cleanly, which reads `EOF`.

Exit status is 0 whenever a report was produced, failed handshake included;
2 on a usage error or when the certificate could not be built, with the
reason on stderr.
