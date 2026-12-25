package helmchart

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	sigsyaml "sigs.k8s.io/yaml"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
)

// The pinned nginx serves the router's real nginx.conf with a staged
// proxy-protocol.conf, and a stub on its loopback backend ports echoes what
// nginx forwards. The host dials the router container over two docker
// networks: each connection's TCP peer is that network's gateway, so one
// gateway is the trusted peer and the other is not.
func TestRouterNginxProxyProtocol(t *testing.T) {
	requireDocker(t)
	image := routerNginxImage(t)
	trusted := newDockerNetwork(t)
	other := newDockerNetwork(t)
	certs := newRouterCerts(t)

	t.Run("nginx -t passes", func(t *testing.T) {
		for _, peers := range [][]string{nil, {trusted.gateway.String() + "/32", "2001:db8::/32"}} {
			dir := stagedRouterDir(t, peers)
			start := filepath.Join(t.TempDir(), "nginx-start.conf")
			writeReadable(t, start, "map $pid $nginx_start {\n    default \"test\";\n}\n")
			args := append(routerMounts(dir, certs.dir), "-v", start+":/tmp/nginx-start.conf:ro",
				"--entrypoint", "nginx", image, "-t", "-c", workerRouterConfigDir+"/nginx.conf")
			docker(t, append([]string{"run", "--rm"}, args...)...)
		}
	})

	router := startRouter(t, image, certs, []string{trusted.gateway.String() + "/32", "2001:db8::/32"}, trusted, other)
	viaTrusted := router.ips[trusted.name]
	viaOther := router.ips[other.name]

	t.Run("application requests reuse the routing listener connection", func(t *testing.T) {
		// One public connection keeps both requests on the same nginx worker.
		conn := router.dial(t, viaOther, 8443, nil, true)
		defer conn.Close()
		reader := bufio.NewReader(conn)
		var listenerID, publicID string
		for i := range 2 {
			_, err := fmt.Fprintf(conn, "GET /reuse HTTP/1.1\r\nHost: router.test\r\nConnection: keep-alive\r\nX-C8s-Connection: client-%d\r\n\r\n", i)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-Stub-Connection") != "" {
				t.Fatalf("GET /reuse = %d, headers %v, want 204 and no Connection header at the listener", resp.StatusCode, resp.Header)
			}
			gotListener := resp.Header.Get("X-Stub-Listener")
			gotPublic := resp.Header.Get("X-Stub-Public")
			if gotListener == "" || gotPublic == "" || strings.HasPrefix(gotPublic, "client-") {
				t.Fatalf("missing listener or router-generated connection ID: %v", resp.Header)
			}
			if i == 0 {
				listenerID, publicID = gotListener, gotPublic
			} else if listenerID != gotListener || publicID != gotPublic {
				t.Fatalf("listener and public connections changed from (%s, %s) to (%s, %s)", listenerID, publicID, gotListener, gotPublic)
			}
		}
	})

	t.Run("a trusted peer's header names the client", func(t *testing.T) {
		for _, client := range []string{"203.0.113.5", "2001:db8::7"} {
			header := proxyV2Header(netip.MustParseAddrPort(net.JoinHostPort(client, "40000")), netip.AddrPortFrom(viaTrusted, 8444))
			resp := router.get(t, viaTrusted, 8444, header, "/echo", "192.0.2.99")
			if resp.err != nil || resp.status != http.StatusOK {
				t.Fatalf("GET via 8444 = %d, %v, want 200", resp.status, resp.err)
			}
			if want := "x-real-ip=" + client + "\n"; !strings.Contains(resp.body, want) {
				t.Errorf("backend saw %q, want %q", resp.body, want)
			}
			if want := "x-forwarded-for=192.0.2.99, " + client + "\n"; !strings.Contains(resp.body, want) {
				t.Errorf("backend saw %q, want %q", resp.body, want)
			}
		}
		v1 := []byte("PROXY TCP4 203.0.113.6 " + viaTrusted.String() + " 40000 8444\r\n")
		if resp := router.get(t, viaTrusted, 8444, v1, "/echo", ""); resp.err != nil || !strings.Contains(resp.body, "x-real-ip=203.0.113.6\n") {
			t.Errorf("GET via 8444 with a v1 header = %d, %v, %q, want the header's client in X-Real-IP", resp.status, resp.err, resp.body)
		}
		// A LOCAL header (version 2, command 0) names no client: the peer is.
		local := []byte("\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00")
		if resp := router.get(t, viaTrusted, 8444, local, "/echo", ""); resp.err != nil || !strings.Contains(resp.body, "x-real-ip="+trusted.gateway.String()+"\n") {
			t.Errorf("GET via 8444 with a LOCAL header = %d, %v, %q, want the peer %s in X-Real-IP", resp.status, resp.err, resp.body, trusted.gateway)
		}
		header := proxyV2Header(netip.MustParseAddrPort("203.0.113.5:40000"), netip.AddrPortFrom(viaTrusted, 8081))
		if resp := router.get(t, viaTrusted, 8081, header, "/.well-known/acme-challenge/trusted", ""); resp.status != http.StatusOK {
			t.Errorf("HTTP-01 via 8081 = %d, %v, want 200 from the challenge port", resp.status, resp.err)
		}
		for _, token := range []string{"another-replicas", "sidecar-down"} {
			if resp := router.get(t, viaTrusted, 8081, header, "/.well-known/acme-challenge/"+token, ""); resp.status != http.StatusOK || resp.body != "ta-attest" {
				t.Errorf("HTTP-01 for %s = %d %q, %v, want 200 from ta-attest", token, resp.status, resp.body, resp.err)
			}
		}
		if resp := router.get(t, viaTrusted, 8081, header, "/", ""); resp.status != http.StatusMovedPermanently {
			t.Errorf("GET / via 8081 = %d, %v, want the 301 upgrade", resp.status, resp.err)
		}
	})

	t.Run("an untrusted peer is refused even naming the trusted one", func(t *testing.T) {
		forged := netip.AddrPortFrom(trusted.gateway, 40000)
		for port, path := range map[uint16]string{8444: "/forged-8444", 8081: "/.well-known/acme-challenge/forged-8081"} {
			resp := router.get(t, viaOther, port, proxyV2Header(forged, netip.AddrPortFrom(viaOther, port)), path, "")
			if resp.err == nil {
				t.Errorf("GET %s via %d from an untrusted peer = %d, want the connection closed", path, port, resp.status)
			}
		}
		router.assertBackendNeverSaw(t, "forged")
	})

	t.Run("an untrusted peer is refused even naming a direct port", func(t *testing.T) {
		direct := map[uint16]uint16{8444: 8443, 8081: 8080}
		for port, path := range map[uint16]string{8444: "/direct-8444", 8081: "/.well-known/acme-challenge/direct-8081"} {
			header := proxyV2Header(netip.MustParseAddrPort("203.0.113.5:40000"), netip.AddrPortFrom(viaOther, direct[port]))
			if resp := router.get(t, viaOther, port, header, path, ""); resp.err == nil {
				t.Errorf("GET %s via %d naming port %d = %d, want the connection closed", path, port, direct[port], resp.status)
			}
		}
		router.assertBackendNeverSaw(t, "direct-")
	})

	t.Run("a PROXY listener refuses a trusted peer sending no header", func(t *testing.T) {
		for port, path := range map[uint16]string{8444: "/headerless-8444", 8081: "/.well-known/acme-challenge/headerless-8081"} {
			if resp := router.get(t, viaTrusted, port, nil, path, ""); resp.err == nil {
				t.Errorf("GET %s via %d without a PROXY header = %d, want the connection closed", path, port, resp.status)
			}
		}
		router.assertBackendNeverSaw(t, "headerless")
	})

	t.Run("responses name no nginx version", func(t *testing.T) {
		for port, path := range map[uint16]string{8443: "/echo", 8080: "/"} {
			if resp := router.get(t, viaOther, port, nil, path, ""); resp.err != nil || resp.server != "nginx" {
				t.Errorf("GET %s via %d: Server = %q, %v, want %q", path, port, resp.server, resp.err, "nginx")
			}
		}
	})

	t.Run("a directory redirect names no port", func(t *testing.T) {
		for port, path := range map[uint16]string{8443: "/.well-known/c8s", 8080: "/.well-known/acme-challenge"} {
			resp := router.get(t, viaOther, port, nil, path, "")
			if resp.err != nil || resp.status != http.StatusMovedPermanently || resp.location != path+"/" {
				t.Errorf("GET %s via %d = %d, Location %q, %v, want 301 to %s/", path, port, resp.status, resp.location, resp.err, path)
			}
		}
	})

	t.Run("a direct listener ignores the trusted CIDRs", func(t *testing.T) {
		for addr, gateway := range map[netip.Addr]netip.Addr{viaTrusted: trusted.gateway, viaOther: other.gateway} {
			resp := router.get(t, addr, 8443, nil, "/echo", "")
			want := "x-real-ip=" + gateway.String() + "\n"
			if resp.status != http.StatusOK || !strings.Contains(resp.body, want) {
				t.Errorf("GET via 8443 from %s = %d %q, %v, want 200 and %q", gateway, resp.status, resp.body, resp.err, want)
			}
		}
	})

	t.Run("each client behind the trusted peer has its own limit budget", func(t *testing.T) {
		// The read zone passes 40 at once and 20 a second after: all 200 pass
		// only if their arrivals spread over 8s, near the client timeout.
		header := proxyV2Header(netip.MustParseAddrPort("198.51.100.1:40000"), netip.AddrPortFrom(viaTrusted, 8444))
		statuses := make(chan liveResponse, 200)
		for range cap(statuses) {
			go func() { statuses <- router.get(t, viaTrusted, 8444, header, "/allowlist", "") }()
		}
		limited := 0
		for range cap(statuses) {
			resp := <-statuses
			switch resp.status {
			case http.StatusTooManyRequests:
				limited++
			case http.StatusOK:
			default:
				t.Errorf("GET /allowlist as one client = %d, %v", resp.status, resp.err)
			}
		}
		if limited == 0 {
			t.Fatalf("%d concurrent reads from one client never met the per-client limit", cap(statuses))
		}
		header = proxyV2Header(netip.MustParseAddrPort("198.51.100.2:40000"), netip.AddrPortFrom(viaTrusted, 8444))
		if resp := router.get(t, viaTrusted, 8444, header, "/allowlist", ""); resp.status != http.StatusOK {
			t.Errorf("GET /allowlist as another client = %d, %v, want 200 from its own budget", resp.status, resp.err)
		}
	})

	t.Run("the access log names only the status of each refusal", func(t *testing.T) {
		// The limit subtest above was refused with 429s; a 200 adds no line.
		if resp := router.get(t, viaOther, 8443, nil, "/echo", ""); resp.status != http.StatusOK {
			t.Fatalf("GET /echo = %d, %v, want 200", resp.status, resp.err)
		}
		// The log is flushed once a minute; reopening it flushes it now.
		docker(t, "exec", router.name, "sh", "-c", "kill -USR1 \"$(cat /tmp/nginx.pid)\"")
		var stdout []byte
		for deadline := time.Now().Add(10 * time.Second); len(stdout) == 0 && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			var err error
			if stdout, err = exec.Command("docker", "logs", router.name).Output(); err != nil {
				t.Fatalf("docker logs %s: %v", router.name, err)
			}
		}
		// Start-up may add 502s from before the stub listened.
		line := regexp.MustCompile(`^\{"level":"info","msg":"front door response","status":(429|5[0-9][0-9])\}$`)
		limited := 0
		for _, got := range strings.Split(strings.TrimSpace(string(stdout)), "\n") {
			m := line.FindStringSubmatch(got)
			if m == nil {
				t.Errorf("router stdout has %q, want only status lines of refusals", got)
				continue
			}
			if m[1] == "429" {
				limited++
			}
		}
		if limited == 0 {
			t.Fatalf("router stdout = %q, want a line per 429", stdout)
		}
	})

	t.Run("each client behind the trusted peer has its own tunnel connections", func(t *testing.T) {
		const limit = liveTunnelConnections
		// A POST whose body never comes holds one of its client's tunnel
		// connections until client_body_timeout.
		post := "POST /.well-known/c8s/tunnel HTTP/1.1\r\nHost: router.test\r\nConnection: close\r\nContent-Length: 1\r\n\r\n"
		header := func(client string) []byte {
			return proxyV2Header(netip.MustParseAddrPort(net.JoinHostPort(client, "40000")), netip.AddrPortFrom(viaTrusted, 8444))
		}
		for _, tc := range []struct {
			name, holder, sharer, other string
		}{
			{"IPv4 by address", "198.51.100.3", "198.51.100.3", "198.51.100.4"},
			{"IPv6 by /64", "2001:db8:1:2::1", "2001:db8:1:2:ffff:0:ffff:9", "2001:db8:1:3::1"},
			{"IPv4-mapped by address", "::ffff:198.51.100.5", "::ffff:198.51.100.5", "::ffff:198.51.100.6"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				held := make([]net.Conn, 0, limit)
				defer func() {
					for _, conn := range held {
						conn.Close()
					}
				}()
				for range limit {
					conn := router.dial(t, viaTrusted, 8444, header(tc.holder), true)
					held = append(held, conn)
					if _, err := io.WriteString(conn, post); err != nil {
						t.Fatal(err)
					}
				}
				// nginx counts a held connection once it has read its headers.
				for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
					got := router.exchange(t, viaTrusted, 8444, header(tc.sharer), true, post+"x")
					if strings.HasPrefix(got, "HTTP/1.1 503 ") && strings.Contains(got, "tunnel_busy") {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("a tunnel POST from %s past %d held by %s = %.40q, want tunnel_busy", tc.sharer, limit, tc.holder, got)
					}
				}
				if got := router.exchange(t, viaTrusted, 8444, header(tc.other), true, post+"x"); !strings.HasPrefix(got, "HTTP/1.1 200 ") {
					t.Errorf("a tunnel POST from %s = %.40q, want 200 from its own connections", tc.other, got)
				}
			})
		}
	})

	t.Run("an empty list refuses every PROXY connection", func(t *testing.T) {
		closed := startRouter(t, image, certs, nil, trusted, other)
		addr := closed.ips[trusted.name]
		for port, path := range map[uint16]string{8444: "/empty-8444", 8081: "/.well-known/acme-challenge/empty-8081"} {
			resp := closed.get(t, addr, port, proxyV2Header(netip.MustParseAddrPort("203.0.113.5:40000"), netip.AddrPortFrom(addr, port)), path, "")
			if resp.err == nil {
				t.Errorf("GET %s via %d with no trusted peer = %d, want the connection closed", path, port, resp.status)
			}
		}
		closed.assertBackendNeverSaw(t, "empty")
	})
}

// requireDocker skips the test where no docker daemon answers, unless
// C8S_REQUIRE_DOCKER=1 makes that a failure. The host must reach container
// addresses directly, which only a rootful daemon on the Linux host offers.
func requireDocker(t *testing.T) {
	t.Helper()
	skip := t.Skip
	if os.Getenv("C8S_REQUIRE_DOCKER") == "1" {
		skip = t.Fatal
	}
	if runtime.GOOS != "linux" {
		skip("the host reaches container addresses only on Linux")
	}
	info, err := exec.Command("docker", "info", "-f", "{{.OperatingSystem}} {{.SecurityOptions}}").Output()
	if err != nil {
		skip("no docker daemon: ", err)
	}
	if strings.Contains(string(info), "Docker Desktop") || strings.Contains(string(info), "rootless") {
		skip("the daemon's containers are not reachable from the host: ", string(info))
	}
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v\n%s%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

// routerNginxImage is the nginx image components.yaml pins, pulled.
func routerNginxImage(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(componentsFile)
	if err != nil {
		t.Fatal(err)
	}
	var components struct {
		RouterNginx struct {
			Image struct {
				Repository string `json:"repository"`
				Digest     string `json:"digest"`
			} `json:"image"`
		} `json:"routerNginx"`
	}
	if err := sigsyaml.Unmarshal(raw, &components); err != nil {
		t.Fatal(err)
	}
	image := components.RouterNginx.Image.Repository + "@" + components.RouterNginx.Image.Digest
	if exec.Command("docker", "image", "inspect", image).Run() != nil {
		docker(t, "pull", "-q", image)
	}
	return image
}

func uniqueName(kind string) string {
	return "c8s-test-" + kind + "-" + strings.ToLower(rand.Text()[:10])
}

type dockerNetwork struct {
	name    string
	gateway netip.Addr
}

func newDockerNetwork(t *testing.T) dockerNetwork {
	t.Helper()
	name := uniqueName("net")
	docker(t, "network", "create", name)
	t.Cleanup(func() { exec.Command("docker", "network", "rm", name).Run() })
	gateway, err := netip.ParseAddr(docker(t, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", name))
	if err != nil {
		t.Fatalf("network %s gateway: %v", name, err)
	}
	return dockerNetwork{name: name, gateway: gateway}
}

type routerCerts struct {
	dir  string
	pool *x509.CertPool
}

// newRouterCerts writes a self-signed router.test leaf where get-cert would:
// tls.crt, tls.key and ca.crt, readable by nginx's user.
func newRouterCerts(t *testing.T) routerCerts {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "router.test"},
		DNSNames:     []string{"router.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dir := readableDir(t)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeReadable(t, filepath.Join(dir, "tls.crt"), certPEM)
	writeReadable(t, filepath.Join(dir, "ca.crt"), certPEM)
	writeReadable(t, filepath.Join(dir, "tls.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return routerCerts{dir: dir, pool: pool}
}

// readableDir is a temporary directory nginx's user can read once mounted.
func readableDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeReadable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// stagedRouterDir holds the router settings worker staging writes for a
// document trusting peers.
// liveTunnelConnections is the per-client tunnel cap the live router is
// staged with, small enough to fill in a test.
const liveTunnelConnections = 64

func stagedRouterDir(t *testing.T, peers []string) string {
	t.Helper()
	outputs, err := nodeservices.RouterOutputs(nodeservices.Router{ProxyProtocolPeers: peers, MaxTunnelConnectionsPerClient: liveTunnelConnections})
	if err != nil {
		t.Fatal(err)
	}
	dir := readableDir(t)
	for name, body := range outputs {
		writeReadable(t, filepath.Join(dir, strings.TrimPrefix(name, "router/")), string(body))
	}
	return dir
}

// routerMounts are the docker run flags placing the worker image's nginx
// files, the staged settings and the credentials where nginx.conf names them.
func routerMounts(settings, certs string) []string {
	return []string{
		"-v", filepath.Join(chartsDir, "lib", "files", "router-nginx") + ":" + workerRouterConfigDir + ":ro",
		"-v", settings + ":" + workerRouterSettingsDir + ":ro",
		"-v", certs + ":/etc/c8s/certs:ro",
		"--mount", "type=tmpfs,destination=/var/lib/c8s-tunnel-body,tmpfs-mode=1777",
	}
}

// stubBackend answers every loopback port nginx proxies to (ta-attest's
// 8800 and 8802, the allowlist proxy's 8801, the acme challenge's 8402) with
// the forwarded client headers, and logs each request it receives.
const stubBackend = `pid /tmp/stub.pid;
error_log stderr;
events {}
http {
    log_format hit "hit $server_port $request_uri";
    access_log /dev/stdout hit;
    server {
        listen 127.0.0.1:8800;
        listen 127.0.0.1:8801;
        listen 127.0.0.1:8802;
        listen 127.0.0.1:8402;
        location = /reuse {
            add_header X-Stub-Connection $http_connection;
            add_header X-Stub-Listener $connection;
            add_header X-Stub-Public $http_x_c8s_connection;
            return 204;
        }
        location = /.well-known/acme-challenge/another-replicas {
            if ($server_port = 8402) {
                return 404;
            }
            return 200 "ta-attest";
        }
        location = /.well-known/acme-challenge/sidecar-down {
            if ($server_port = 8402) {
                return 444;
            }
            return 200 "ta-attest";
        }
        location / {
            default_type text/plain;
            return 200 "x-real-ip=$http_x_real_ip\nx-forwarded-for=$http_x_forwarded_for\n";
        }
    }
}
`

type liveRouter struct {
	name string
	stub string
	ips  map[string]netip.Addr
	tls  *tls.Config
}

// startRouter runs serve.sh as the router pod does, on both networks, with
// the stub backend in its network namespace, and waits until it answers.
func startRouter(t *testing.T, image string, certs routerCerts, peers []string, networks ...dockerNetwork) *liveRouter {
	t.Helper()
	name := uniqueName("router")
	args := append([]string{"run", "-d", "--name", name, "--network", networks[0].name},
		routerMounts(stagedRouterDir(t, peers), certs.dir)...)
	args = append(args, "--entrypoint", "/bin/sh", image, workerRouterConfigDir+"/serve.sh")
	docker(t, args...)
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("router logs:\n%s", logs)
		}
		exec.Command("docker", "rm", "-f", name).Run()
	})
	for _, network := range networks[1:] {
		docker(t, "network", "connect", network.name, name)
	}

	stubConf := filepath.Join(readableDir(t), "stub.conf")
	writeReadable(t, stubConf, stubBackend)
	stub := uniqueName("stub")
	docker(t, "run", "-d", "--name", stub, "--network", "container:"+name, "-v", stubConf+":/etc/stub.conf:ro",
		"--entrypoint", "nginx", image, "-c", "/etc/stub.conf", "-g", "daemon off;")
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", stub).Run() })

	r := &liveRouter{
		name: name,
		stub: stub,
		ips:  make(map[string]netip.Addr),
		tls:  &tls.Config{RootCAs: certs.pool, ServerName: "router.test", MinVersion: tls.VersionTLS12},
	}
	for _, network := range networks {
		ip, err := netip.ParseAddr(docker(t, "inspect", "-f", fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", network.name), name))
		if err != nil {
			t.Fatalf("router address on %s: %v", network.name, err)
		}
		r.ips[network.name] = ip
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp := r.get(t, r.ips[networks[0].name], 8443, nil, "/readyz", "")
		if resp.status == http.StatusOK {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("the router never answered /readyz through the stub: %d, %v", resp.status, resp.err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

type liveResponse struct {
	status   int
	server   string
	location string
	body     string
	err      error
}

// get sends one request on a fresh connection to addr:port, first writing
// header (a PROXY header, or nil) and then speaking TLS on 8443 and 8444.
func (r *liveRouter) get(t *testing.T, addr netip.Addr, port uint16, header []byte, path, forwardedFor string) liveResponse {
	t.Helper()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, port).String())
		if err != nil {
			return nil, err
		}
		if _, err := conn.Write(header); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
	scheme := "http"
	transport := &http.Transport{DisableKeepAlives: true, DialContext: dial}
	if port == 8443 || port == 8444 {
		scheme = "https"
		transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(conn, r.tls)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			return tlsConn, nil
		}
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, scheme+"://router.test"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	resp, err := client.Do(req)
	if err != nil {
		return liveResponse{err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return liveResponse{status: resp.StatusCode, server: resp.Header.Get("Server"), location: resp.Header.Get("Location"), body: string(body), err: err}
}

// dial opens a connection to addr:port, writes header (a PROXY header, or
// nil), and when overTLS completes a TLS handshake on it.
func (r *liveRouter) dial(t *testing.T, addr netip.Addr, port uint16, header []byte, overTLS bool) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(addr, port).String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(header); err != nil {
		t.Fatal(err)
	}
	if !overTLS {
		return conn
	}
	tlsConn := tls.Client(conn, r.tls)
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake via %d: %v", port, err)
	}
	return tlsConn
}

// exchange sends request on a fresh connection from dial and returns
// everything nginx writes back before it closes the connection.
func (r *liveRouter) exchange(t *testing.T, addr netip.Addr, port uint16, header []byte, overTLS bool, request string) string {
	t.Helper()
	conn := r.dial(t, addr, port, header, overTLS)
	defer conn.Close()
	// nginx may close the connection before reading all of request, and a
	// refused one ends in EOF or a reset: only the bytes read back matter.
	_, _ = io.WriteString(conn, request)
	reply, _ := io.ReadAll(conn)
	return string(reply)
}

// assertBackendNeverSaw fails if the stub logged a request whose URI holds
// marker. The stub logs each request as it answers it, and nginx proxies
// nothing for a refused connection, so the log is complete once the refusals
// have returned.
func (r *liveRouter) assertBackendNeverSaw(t *testing.T, marker string) {
	t.Helper()
	logs, err := exec.Command("docker", "logs", r.stub).CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs %s: %v\n%s", r.stub, err, logs)
	}
	if !strings.Contains(string(logs), "hit ") {
		t.Fatalf("the stub logged no request, so its log proves nothing:\n%s", logs)
	}
	for line := range strings.SplitSeq(string(logs), "\n") {
		if strings.Contains(line, marker) {
			t.Errorf("the backend received a refused request: %s", line)
		}
	}
}

// proxyV2Header is a PROXY protocol v2 header for a TCP connection from src
// to dst, both of one address family.
func proxyV2Header(src, dst netip.AddrPort) []byte {
	family := byte(0x11) // TCP over IPv4
	if src.Addr().Is6() {
		family = 0x21 // TCP over IPv6
	}
	srcAddr, dstAddr := src.Addr(), dst.Addr()
	if family == 0x21 && dstAddr.Is4() {
		dstAddr = netip.AddrFrom16(dstAddr.As16())
	}
	addresses := append(srcAddr.AsSlice(), dstAddr.AsSlice()...)
	addresses = binary.BigEndian.AppendUint16(addresses, src.Port())
	addresses = binary.BigEndian.AppendUint16(addresses, dst.Port())
	header := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, family) // version 2, PROXY command
	header = binary.BigEndian.AppendUint16(header, uint16(len(addresses)))
	return append(header, addresses...)
}
