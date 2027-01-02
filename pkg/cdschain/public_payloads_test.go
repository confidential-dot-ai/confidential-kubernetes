package cdschain

import (
	"crypto/ecdsa"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

const publicEntrySchemaVectorCount = 15

// inputCanary marks test input that an error must not repeat.
const inputCanary = "input-canary"

const workerAnchor = "worker anchor"

var (
	operatorKeyPEM   = pemWithBody("b3BlcmF0b3I=")
	rotatedKeyPEM    = pemWithBody("cm90YXRlZA==")
	caKeyPEM         = pemWithBody("Y2E=")
	registerHex      = strings.Repeat("a", 96)
	rootfsSHA256     = "sha256:" + strings.Repeat("b", 64)
	taAnchorSHA256   = "sha256:" + strings.Repeat("d", 64)
	allowlistSHA256  = "sha256:" + strings.Repeat("e", 64)
	prevHash         = strings.Repeat("1", 64)
	tdxWant          = TDXBoot{MRTD: strings.Repeat("1", 96), RTMR1: strings.Repeat("2", 96), RTMR2: strings.Repeat("3", 96)}
	bootRefWant      = ManifestRef{URL: "https://example.com/boot.json", SHA256: "sha256:" + strings.Repeat("c", 64)}
	c8sRefWant       = ManifestRef{URL: "https://example.com/c8s.json", SHA256: "sha256:" + strings.Repeat("f", 64)}
	allowlistRefWant = ManifestRef{URL: "https://example.com/allowlist.json", SHA256: "sha256:" + strings.Repeat("9", 64)}
)

type object = map[string]any

func TestPublicEntrySchemaVectors(t *testing.T) {
	var count int
	for _, tc := range readSpecVectors[schemaVector](t, "chains-schemas.json", chainSchemaVectorsSHA256) {
		if tc.Schema != "public-entry.schema.json" {
			continue
		}
		count++
		t.Run(tc.Name, func(t *testing.T) {
			raw, err := jcs.Canonicalize(tc.Input)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signAndVerify(t, Public, raw)
			if err == nil {
				_, err = ParsePublicEntry(signed)
			}
			if (err == nil) != tc.Expected {
				t.Fatalf("accepted = %t, want %t", err == nil, tc.Expected)
			}
		})
	}
	if count != publicEntrySchemaVectorCount {
		t.Fatalf("got %d public entry vectors, want %d", count, publicEntrySchemaVectorCount)
	}
}

func TestParsePublicEntryAccepts(t *testing.T) {
	b := publicBodies()
	b["crlf operator key"] = edit(b["operator_keys"], func(o object) { payloadOf(o)["keys"] = []any{strings.ReplaceAll(operatorKeyPEM, "\n", "\r\n")} })
	b["snp build"] = edit(b["accepted_ta"], func(o object) { payloadOf(o)["builds"] = []any{snpTABuild()} })
	b["replica_slots 1"] = edit(b["genesis"], func(o object) { payloadOf(o)["replica_slots"] = 1 })
	b["replica_slots 5"] = edit(b["genesis"], func(o object) { payloadOf(o)["replica_slots"] = 5 })
	b["empty pools"] = edit(b["nodes"], func(o object) { payloadOf(o)["pools"] = []any{} })
	for name, body := range b {
		if _, err := parsePublicObject(t, body()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestParsePublicEntryKeepsValues(t *testing.T) {
	b := publicBodies()
	rotationEntry := mustParsePublic(t, b["operator_keys"])
	if rotationEntry.Cluster != inputCanary || rotationEntry.Seq != 1 || rotationEntry.Prev.String() != prevHash ||
		!slices.Equal(rotationEntry.Payload.(OperatorKeyRotation).Keys, []string{rotatedKeyPEM, operatorKeyPEM}) {
		t.Fatal("operator key rotation differs from its body")
	}
	genesis := mustParsePublic(t, b["genesis"]).Payload.(PublicGenesis)
	build := genesis.AcceptedTA[0]
	if genesis.CAPublicKeyPEM != caKeyPEM || genesis.ReplicaSlots != 3 || build.Boot.TDX != tdxWant ||
		build.C8sRootfs != rootfsSHA256 || build.BootRef != bootRefWant || build.C8sRef != c8sRefWant {
		t.Fatal("genesis differs from its body")
	}
	snpEntry := mustParsePublic(t, edit(b["accepted_ta"], func(o object) { payloadOf(o)["builds"] = []any{snpTABuild()} }))
	snpBuild := snpEntry.Payload.(AcceptedTA).Builds[0]
	if snpBuild.Platform != "snp" || snpBuild.Boot.SNP.Measurement != registerHex || snpBuild.TrustAnchorSHA256 != taAnchorSHA256 {
		t.Fatal("SNP build entry differs from its body")
	}
	if string(mustParsePublic(t, b["nodes"]).Payload.(WorkerPools).Pools[0].TrustAnchor) != workerAnchor {
		t.Fatal("trust anchor bytes are not the decoded trust_anchor_b64")
	}
	allowlist := mustParsePublic(t, b["allowlist_digest"]).Payload.(AllowlistDigest)
	if allowlist.SHA256 != allowlistSHA256 || allowlist.ManifestRef != allowlistRefWant {
		t.Fatal("allowlist digest entry differs from its body")
	}
	if string(mustParsePublic(t, b["routes"]).Payload.(PublicRoutes)) != `{"version":"c8s.routes/v2"}` {
		t.Fatal("routes document is not the exact payload bytes")
	}
}

func TestParsePublicEntryRefuses(t *testing.T) {
	b := publicBodies()
	rotationBody := b["operator_keys"]
	genesisBody, taBody := b["genesis"], b["accepted_ta"]
	nodesBody, allowlistBody, routesBody := b["nodes"], b["allowlist_digest"], b["routes"]
	cases := map[string]func() object{
		"rotation at seq 0":           edit(rotationBody, func(o object) { o["seq"], o["prev"] = 0, entryZeroPrev }),
		"private member type":         edit(rotationBody, func(o object) { o["type"] = "member" }),
		"private secret type":         edit(rotationBody, func(o object) { o["type"] = "secret" }),
		"private infra type":          edit(rotationBody, func(o object) { o["type"] = "infra" }),
		"unknown entry type":          edit(rotationBody, func(o object) { o["type"] = inputCanary }),
		"absent prev at seq 1":        edit(rotationBody, func(o object) { delete(o, "prev") }),
		"empty cluster":               edit(rotationBody, func(o object) { o["cluster"] = "" }),
		"unknown body field":          edit(rotationBody, func(o object) { o[inputCanary] = 1 }),
		"unknown payload field":       edit(rotationBody, func(o object) { payloadOf(o)[inputCanary] = 1 }),
		"null payload":                edit(rotationBody, func(o object) { o["payload"] = nil }),
		"operator key not PEM":        edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{inputCanary} }),
		"undecodable operator key":    edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("A")} }),
		"text before operator key":    edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{inputCanary + "\n" + operatorKeyPEM} }),
		"PEM header in operator key":  edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("Proc-Type: 4,ENCRYPTED\n\nb3BlcmF0b3I=")} }),
		"space in operator key":       edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("b3Bl cmF0b3I=")} }),
		"blank line in operator key":  edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("b3Bl\n\ncmF0b3I=")} }),
		"invalid second operator key": edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{operatorKeyPEM, inputCanary} }),
		"duplicate operator key":      edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{operatorKeyPEM, operatorKeyPEM} }),
		"no operator keys":            edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{} }),
		"null keys":                   edit(rotationBody, func(o object) { payloadOf(o)["keys"] = nil }),
		"genesis at seq 1":            edit(genesisBody, func(o object) { o["seq"], o["prev"] = 1, prevHash }),
		"absent seq":                  edit(genesisBody, func(o object) { delete(o, "seq") }),
		"null seq":                    edit(genesisBody, func(o object) { o["seq"] = nil }),
		"replica_slots 2":             edit(genesisBody, func(o object) { payloadOf(o)["replica_slots"] = 2 }),
		"genesis without keys":        edit(genesisBody, func(o object) { payloadOf(o)["operator_keys"] = []any{} }),
		"duplicate genesis build":     edit(genesisBody, func(o object) { payloadOf(o)["accepted_ta"] = []any{taBuild(), taBuild()} }),
		"duplicate genesis key":       edit(genesisBody, func(o object) { payloadOf(o)["operator_keys"] = []any{operatorKeyPEM, operatorKeyPEM} }),
		"invalid second genesis key":  edit(genesisBody, func(o object) { payloadOf(o)["operator_keys"] = []any{operatorKeyPEM, inputCanary} }),
		"genesis without builds":      edit(genesisBody, func(o object) { payloadOf(o)["accepted_ta"] = []any{} }),
		"invalid genesis build":       edit(genesisBody, func(o object) { firstItem(o, "accepted_ta")["c8s_rootfs"] = inputCanary }),
		"ca key not PEM":              edit(genesisBody, func(o object) { payloadOf(o)["ca_pubkey_pem"] = inputCanary }),
		"text before ca key":          edit(genesisBody, func(o object) { payloadOf(o)["ca_pubkey_pem"] = inputCanary + "\n" + caKeyPEM }),
		"null operator_keys":          edit(genesisBody, func(o object) { payloadOf(o)["operator_keys"] = nil }),
		"null accepted_ta":            edit(genesisBody, func(o object) { payloadOf(o)["accepted_ta"] = nil }),
		"unknown build field":         edit(taBody, func(o object) { firstItem(o, "builds")[inputCanary] = 1 }),
		"snp tuple under tdx":         edit(taBody, func(o object) { firstItem(o, "builds")["boot"] = snpBoot() }),
		"tdx and snp tuples":          edit(taBody, func(o object) { bootOf(firstItem(o, "builds"))["snp"] = snpBoot()["snp"] }),
		"snp and tdx tuples": edit(taBody, func(o object) {
			payloadOf(o)["builds"] = []any{snpTABuild()}
			bootOf(firstItem(o, "builds"))["tdx"] = tdxBoot()["tdx"]
		}),
		"tdx tuple without rtmr2": edit(taBody, func(o object) { delete(tdxRegisters(o), "rtmr2") }),
		"uppercase tdx register":  edit(taBody, func(o object) { tdxRegisters(o)["mrtd"] = strings.ToUpper(registerHex) }),
		"uppercase snp measurement": edit(taBody, func(o object) {
			payloadOf(o)["builds"] = []any{snpTABuild()}
			bootOf(firstItem(o, "builds"))["snp"] = object{"measurement": strings.ToUpper(registerHex)}
		}),
		"97-character tdx register": edit(taBody, func(o object) { tdxRegisters(o)["mrtd"] = registerHex + "a" }),
		"95-character rtmr1":        edit(taBody, func(o object) { tdxRegisters(o)["rtmr1"] = registerHex[1:] }),
		"uppercase rtmr2":           edit(taBody, func(o object) { tdxRegisters(o)["rtmr2"] = strings.ToUpper(registerHex) }),
		"untagged c8s_rootfs":       edit(taBody, func(o object) { firstItem(o, "builds")["c8s_rootfs"] = strings.Repeat("b", 64) }),
		"65-hex c8s_rootfs":         edit(taBody, func(o object) { firstItem(o, "builds")["c8s_rootfs"] = rootfsSHA256 + "b" }),
		"untagged anchor digest":    edit(taBody, func(o object) { firstItem(o, "builds")["trust_anchor_sha256"] = strings.Repeat("d", 64) }),
		"untagged boot_ref digest":  edit(taBody, func(o object) { buildManifest(o, "boot_ref")["sha256"] = strings.Repeat("c", 64) }),
		"absent c8s_ref":            edit(taBody, func(o object) { delete(firstItem(o, "builds"), "c8s_ref") }),
		"untagged c8s_ref digest":   edit(taBody, func(o object) { buildManifest(o, "c8s_ref")["sha256"] = strings.Repeat("c", 64) }),
		"invalid url escape":        edit(taBody, func(o object) { buildManifest(o, "c8s_ref")["url"] = "https://example.com/%zz" }),
		"invalid ip literal":        edit(taBody, func(o object) { buildManifest(o, "boot_ref")["url"] = "https://[:::]/m" }),
		"space in manifest url":     edit(taBody, func(o object) { buildManifest(o, "boot_ref")["url"] = "https://example.com/a b" }),
		"backslash in manifest url": edit(taBody, func(o object) { buildManifest(o, "boot_ref")["url"] = `https://example.com/a\b` }),
		"http manifest url":         edit(taBody, func(o object) { buildManifest(o, "boot_ref")["url"] = "http://" + inputCanary }),
		"duplicate build":           edit(taBody, func(o object) { payloadOf(o)["builds"] = []any{firstItem(o, "builds"), firstItem(o, "builds")} }),
		"no builds":                 edit(taBody, func(o object) { payloadOf(o)["builds"] = []any{} }),
		"null builds":               edit(taBody, func(o object) { payloadOf(o)["builds"] = nil }),
		"null boot":                 edit(taBody, func(o object) { firstItem(o, "builds")["boot"] = nil }),
		"null tdx tuple":            edit(taBody, func(o object) { firstItem(o, "builds")["boot"] = object{"tdx": nil} }),
		"miscased seq":              edit(genesisBody, func(o object) { o["Seq"] = o["seq"]; delete(o, "seq") }),
		"null boot_ref":             edit(taBody, func(o object) { firstItem(o, "builds")["boot_ref"] = nil }),
		"null c8s_ref":              edit(taBody, func(o object) { firstItem(o, "builds")["c8s_ref"] = nil }),
		"null snp tuple":            edit(nodesBody, func(o object) { firstItem(o, "pools")["boot"] = object{"snp": nil} }),
		"uppercase measurement": edit(nodesBody, func(o object) {
			bootOf(firstItem(o, "pools"))["snp"] = object{"measurement": strings.ToUpper(registerHex)}
		}),
		"tdx tuple under snp":       edit(nodesBody, func(o object) { firstItem(o, "pools")["boot"] = tdxBoot() }),
		"unknown pool field":        edit(nodesBody, func(o object) { firstItem(o, "pools")[inputCanary] = 1 }),
		"duplicate pool":            edit(nodesBody, func(o object) { payloadOf(o)["pools"] = []any{firstItem(o, "pools"), firstItem(o, "pools")} }),
		"empty pool name":           edit(nodesBody, func(o object) { firstItem(o, "pools")["pool"] = "" }),
		"empty trust anchor":        edit(nodesBody, func(o object) { firstItem(o, "pools")["trust_anchor_b64"] = "" }),
		"noncanonical anchor b64":   edit(nodesBody, func(o object) { firstItem(o, "pools")["trust_anchor_b64"] = "YR==" }),
		"null pools":                edit(nodesBody, func(o object) { payloadOf(o)["pools"] = nil }),
		"null trust_anchor_b64":     edit(nodesBody, func(o object) { firstItem(o, "pools")["trust_anchor_b64"] = nil }),
		"untagged allowlist digest": edit(allowlistBody, func(o object) { payloadOf(o)["sha256"] = strings.Repeat("e", 64) }),
		"untagged manifest digest":  edit(allowlistBody, func(o object) { allowlistManifest(o)["sha256"] = strings.Repeat("c", 64) }),
		"http allowlist manifest":   edit(allowlistBody, func(o object) { allowlistManifest(o)["url"] = "http://" + inputCanary }),
		"null manifest_ref":         edit(allowlistBody, func(o object) { payloadOf(o)["manifest_ref"] = nil }),
		"routes not an object":      edit(routesBody, func(o object) { o["payload"] = []any{} }),
		"null routes payload":       edit(routesBody, func(o object) { o["payload"] = nil }),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePublicObject(t, body()); err == nil || strings.Contains(err.Error(), inputCanary) {
				t.Fatalf("got %v, want an error that quotes no input", err)
			}
		})
	}
}

func TestParsePublicEntryRefusesPrivateSignature(t *testing.T) {
	raw, err := jcs.Marshal(publicBodies()["operator_keys"]())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signAndVerify(t, Private, raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicEntry(signed); err == nil {
		t.Fatal("ParsePublicEntry accepted a body that verified as a private chain entry")
	}
}

// publicBodies returns a builder of a valid body of each public entry type.
func publicBodies() map[string]func() object {
	return map[string]func() object{
		"genesis": func() object {
			return publicEntryBody(0, entryZeroPrev, "genesis", object{
				"operator_keys": []any{operatorKeyPEM},
				"ca_pubkey_pem": caKeyPEM,
				"accepted_ta":   []any{taBuild()},
				"replica_slots": 3,
			})
		},
		"operator_keys": func() object {
			return publicEntryBody(1, prevHash, "operator_keys", object{"keys": []any{rotatedKeyPEM, operatorKeyPEM}})
		},
		"accepted_ta": func() object { return publicEntryBody(1, prevHash, "accepted_ta", object{"builds": []any{taBuild()}}) },
		"nodes":       func() object { return publicEntryBody(1, prevHash, "nodes", object{"pools": []any{workerPool()}}) },
		"allowlist_digest": func() object {
			return publicEntryBody(1, prevHash, "allowlist_digest", object{"sha256": allowlistSHA256, "manifest_ref": manifestRef(allowlistRefWant)})
		},
		"routes": func() object { return publicEntryBody(1, prevHash, "routes", object{"version": "c8s.routes/v2"}) },
	}
}

func publicEntryBody(seq int, prev, entryType string, payload object) object {
	return object{
		"v":       2,
		"cluster": inputCanary,
		"seq":     seq,
		"prev":    prev,
		"type":    entryType,
		"payload": payload,
	}
}

func taBuild() object {
	pins := launchPins("tdx", tdxBoot())
	pins["trust_anchor_sha256"] = taAnchorSHA256
	return pins
}

func snpTABuild() object {
	pins := launchPins("snp", snpBoot())
	pins["trust_anchor_sha256"] = taAnchorSHA256
	return pins
}

func workerPool() object {
	pins := launchPins("snp", snpBoot())
	pins["pool"], pins["trust_anchor_b64"] = "gpu", base64.StdEncoding.EncodeToString([]byte(workerAnchor))
	return pins
}

func tdxBoot() object {
	return object{"tdx": object{"mrtd": tdxWant.MRTD, "rtmr1": tdxWant.RTMR1, "rtmr2": tdxWant.RTMR2}}
}

func snpBoot() object { return object{"snp": object{"measurement": registerHex}} }

func launchPins(platform string, boot object) object {
	return object{
		"platform":   platform,
		"boot":       boot,
		"c8s_rootfs": rootfsSHA256,
		"boot_ref":   manifestRef(bootRefWant),
		"c8s_ref":    manifestRef(c8sRefWant),
	}
}

func manifestRef(ref ManifestRef) object { return object{"url": ref.URL, "sha256": ref.SHA256} }

// edit returns a builder of body with change applied.
func edit(body func() object, change func(object)) func() object {
	return func() object {
		o := body()
		change(o)
		return o
	}
}

func pemWithBody(body string) string {
	return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n"
}

func payloadOf(body object) object { return body["payload"].(object) }

// firstItem returns the first element of the payload's list.
func firstItem(body object, list string) object { return payloadOf(body)[list].([]any)[0].(object) }

func bootOf(build object) object { return build["boot"].(object) }

// tdxRegisters returns the TDX registers of the first build.
func tdxRegisters(body object) object { return bootOf(firstItem(body, "builds"))["tdx"].(object) }

// buildManifest returns a manifest reference of the first build.
func buildManifest(body object, ref string) object { return firstItem(body, "builds")[ref].(object) }

func allowlistManifest(body object) object { return payloadOf(body)["manifest_ref"].(object) }

// parsePublicObject signs body as a public entry, verifies it and parses it.
func parsePublicObject(t *testing.T, body object) (PublicEntry, error) {
	t.Helper()
	raw, err := jcs.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signAndVerify(t, Public, raw)
	if err != nil {
		t.Fatal(err)
	}
	return ParsePublicEntry(signed)
}

func mustParsePublic(t *testing.T, body func() object) PublicEntry {
	t.Helper()
	entry, err := parsePublicObject(t, body())
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func signAndVerify(t *testing.T, side Side, raw []byte) (SignedBody, error) {
	t.Helper()
	key := p256Key(t)
	entry, err := SignEnvelope(side, key, raw)
	if err != nil {
		return SignedBody{}, err
	}
	return entry.VerifySignature(side, []*ecdsa.PublicKey{&key.PublicKey})
}
