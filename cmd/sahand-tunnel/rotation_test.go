package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"
)

// withTestConfig swaps appCfg for the duration of a test.
func withTestConfig(t *testing.T, cfg Config) {
	t.Helper()
	t.Setenv("SAHAND_CONFIG", filepath.Join(testTempDir(t), "config.json"))
	stateMu.Lock()
	prev := appCfg
	appCfg = cfg
	stateMu.Unlock()
	t.Cleanup(func() {
		stateMu.Lock()
		appCfg = prev
		stateMu.Unlock()
	})
}

func rotationTestPeer(enabled ...int) ServerPeer {
	tunnels := defaultTunnelsForServer()
	on := map[int]bool{}
	for _, id := range enabled {
		on[id] = true
	}
	for i := range tunnels {
		tunnels[i].Enabled = on[tunnels[i].ID]
	}
	return ServerPeer{ID: "rotpeer0000000000", IP: "127.0.0.1", Running: false, Tunnels: tunnels}
}

func setTunnel(p *ServerPeer, id int, f func(*TunnelConfig)) {
	for i := range p.Tunnels {
		if p.Tunnels[i].ID == id {
			f(&p.Tunnels[i])
		}
	}
}

func TestSortedTunnelIndicesOnlyEnabled(t *testing.T) {
	p := rotationTestPeer(1, 8, 10)
	got := map[int]bool{}
	for _, idx := range sortedTunnelIndices(p.Tunnels) {
		got[p.Tunnels[idx].ID] = true
	}
	if len(got) != 3 || !got[1] || !got[8] || !got[10] {
		t.Fatalf("candidates must be exactly the enabled methods 1, 8, 10; got %v", got)
	}
	if n := len(sortedTunnelIndices(rotationTestPeer().Tunnels)); n != 0 {
		t.Fatalf("no enabled method must give no candidate, got %d", n)
	}
}

func TestActiveMethodClearedWhenDisabled(t *testing.T) {
	p := rotationTestPeer(1)
	p.Running = true
	p.Status = "CONNECTED"
	p.ActiveMethodID, p.ActiveMethod, p.ActivePort = 25, "GRE + TLS Carrier", 28025
	if !clearActiveIfDisabled(&p) {
		t.Fatalf("active method 25 is disabled and must be cleared")
	}
	if p.ActiveMethodID != 0 || p.ActiveMethod != "" || p.ActivePort != 0 || p.Status != "TESTING" {
		t.Fatalf("not cleared: %+v", p)
	}
	p.ActiveMethodID, p.ActiveMethod = 1, "WSS"
	if clearActiveIfDisabled(&p) || p.ActiveMethodID != 1 {
		t.Fatalf("enabled active method must be kept")
	}
}

func TestInboundDoesNotSetDisabledOrMasterActive(t *testing.T) {
	p := rotationTestPeer(1, 8)
	if inboundMaySetActive(&p, "agent", 25) {
		t.Fatalf("inbound over a disabled method must not become active")
	}
	if !inboundMaySetActive(&p, "agent", 8) {
		t.Fatalf("agent: inbound over an enabled method may become active")
	}
	if inboundMaySetActive(&p, "master", 8) {
		t.Fatalf("master picks its active method from its own outbound probes")
	}
}

func TestMarkInboundIgnoresDisabledMethod(t *testing.T) {
	p := rotationTestPeer(1)
	p.ActiveMethodID, p.ActiveMethod = 1, "WSS"
	withTestConfig(t, Config{Role: "agent", Servers: []ServerPeer{p}})
	markPeerConnectedInbound(p.ID, p.IP, 25, 28025, 1)
	stateMu.RLock()
	got := appCfg.Servers[0].ActiveMethodID
	stateMu.RUnlock()
	if got != 1 {
		t.Fatalf("inbound over disabled method 25 changed the active method to %d", got)
	}
}

func TestEntryTunnelFollowsActiveMethod(t *testing.T) {
	p := rotationTestPeer(1, 8, 10)
	for _, id := range []int{1, 8, 10} {
		setTunnel(&p, id, func(tc *TunnelConfig) { tc.ForwardPorts = "32100" })
	}
	setTunnel(&p, 10, func(tc *TunnelConfig) { tc.ForwardPorts = "32100,32200" })
	p.ActiveMethodID = 8
	withTestConfig(t, Config{Role: "master", Servers: []ServerPeer{p}})
	var tc1 TunnelConfig
	for _, tc := range p.Tunnels {
		if tc.ID == 1 {
			tc1 = tc
		}
	}
	if _, got := entryTunnelFor(p, tc1, "32100"); got.ID != 8 {
		t.Fatalf("shared port must be carried by the active method 8, got %d", got.ID)
	}
	if _, got := entryTunnelFor(p, tc1, "32999"); got.ID != 1 {
		t.Fatalf("port not listed by the active method stays on the binding method, got %d", got.ID)
	}
	stateMu.Lock()
	setTunnel(&appCfg.Servers[0], 8, func(tc *TunnelConfig) { tc.Enabled = false })
	stateMu.Unlock()
	if _, got := entryTunnelFor(p, tc1, "32100"); got.ID != 1 {
		t.Fatalf("a disabled active method must never carry traffic, got %d", got.ID)
	}
}

// RFC 7914 §11 / common PBKDF2-HMAC-SHA256 vectors, and the old hand-rolled
// implementation, must agree with the stdlib-based pbkdf2SHA256.
func TestPBKDF2Compat(t *testing.T) {
	got := hex.EncodeToString(pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32))
	if got != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatalf("pbkdf2 c=1: %s", got)
	}
	got = hex.EncodeToString(pbkdf2SHA256([]byte("password"), []byte("salt"), 4096, 32))
	if got != "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a" {
		t.Fatalf("pbkdf2 c=4096: %s", got)
	}
	old := func(password, salt []byte, iterations int) []byte {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{0, 0, 0, 1})
		u := mac.Sum(nil)
		out := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range out {
				out[j] ^= u[j]
			}
		}
		return out
	}
	salt, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	if hex.EncodeToString(old([]byte("s3cret pass"), salt, 3000)) != hex.EncodeToString(pbkdf2SHA256([]byte("s3cret pass"), salt, 3000, 32)) {
		t.Fatalf("stdlib pbkdf2 differs from the previous implementation")
	}
}

func TestGREStatusDisabledHasNoInterface(t *testing.T) {
	// startGREFRPServer with Method 25 disabled must not try to build the
	// kernel interface (it reports DISABLED); in tests we run unprivileged, so
	// this only checks the status path.
	p := rotationTestPeer(1)
	withTestConfig(t, Config{Role: "master", Servers: []ServerPeer{p}})
	var tc TunnelConfig
	for _, x := range p.Tunnels {
		if x.ID == 25 {
			tc = x
		}
	}
	tc.ListenPort = 0 // ephemeral
	ln, _, _, err := startGREFRPServer(p, tc)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer stopGREFRPPeerResources(p.ID)
	defer ln.Close()
	d, ok := GetGREFRPDiagnostics(p.ID)
	if !ok {
		t.Fatalf("no diagnostics")
	}
	_ = d
	greFRPRuntimeMu.RLock()
	rt := greFRPRuntimes[p.ID]
	greFRPRuntimeMu.RUnlock()
	if st, _ := rt.greStatus.Load().(string); st != "DISABLED (no GRE interface)" {
		t.Fatalf("disabled method 25 GRE status = %q", st)
	}
}

func TestDiscoveryRetryBackoff(t *testing.T) {
	for i := 0; i < 50; i++ {
		if d := discoveryRetryDelay(1); d < 60*time.Second || d > 90*time.Second {
			t.Fatalf("round 1 delay %v", d)
		}
		if d := discoveryRetryDelay(3); d < 4*time.Minute || d > 6*time.Minute {
			t.Fatalf("round 3 delay %v", d)
		}
		if d := discoveryRetryDelay(9); d < 10*time.Minute || d > 30*time.Minute {
			t.Fatalf("round 9 delay %v", d)
		}
	}
}
