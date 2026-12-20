package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// An empty pin must not accept an arbitrary certificate any more.
func TestVerifyCertPinFailsClosedWhenEmpty(t *testing.T) {
	if err := verifyCertPin([][]byte{[]byte("any certificate")}, ""); err == nil {
		t.Fatal("empty pin accepted a certificate")
	}
	if err := verifyCertPin([][]byte{[]byte("x")}, "  "); err == nil {
		t.Fatal("blank pin accepted a certificate")
	}
}

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.5.0", "v0.5.0", 0},
		{"v0.5.0", "v0.5.1", -1},
		{"v0.10.0", "v0.9.9", 1},
		{"1.0", "0.9.9", 1},
		{"v0.5.0-rc1", "v0.5.0", 0},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Fatalf("compareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
	if !isDevVersion("dev-abc1234") || isDevVersion("v0.5.0") {
		t.Fatal("isDevVersion")
	}
	if !strings.HasPrefix(normalizeVersion("v0.5.0"), "0.5") {
		t.Fatal("normalizeVersion")
	}
}

// A paired peer must keep working after the token's one-year pairing window:
// the expiry is checked when pairing, not on every connection.
func TestStoredTokenSurvivesPairingExpiry(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	stateMu.RLock()
	cfg := appCfg
	stateMu.RUnlock()

	tokenClock = func() time.Time { return time.Now().Add(-400 * 24 * time.Hour) }
	defer func() { tokenClock = time.Now }()
	raw, err := generatePeerToken(cfg, peer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAndValidateToken(raw); err == nil {
		t.Fatal("expired token accepted for a new pairing")
	}
	if _, err := parseStoredToken(raw); err != nil {
		t.Fatalf("stored token rejected after expiry: %v", err)
	}
	peer.Token = raw
	if _, err := derivePeerAuthKey(cfg, peer); err != nil {
		t.Fatalf("derivePeerAuthKey failed for an established peer: %v", err)
	}
}

func TestCheckForUpdateChannels(t *testing.T) {
	stable := `{"tag_name":"v0.5.1","prerelease":false,"draft":false,"assets":[{"name":"SHA256SUMS"},{"name":"sahand-tunnel-linux-amd64"},{"name":"sahand-tunnel-linux-arm64"}]}`
	old := `{"tag_name":"0.3.0","prerelease":false,"draft":false,"assets":[]}`
	latest := stable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + updateRepo + "/releases/latest":
			_, _ = w.Write([]byte(latest))
		case "/repos/" + updateRepo + "/git/ref/tags/dev":
			_, _ = w.Write([]byte(`{"object":{"sha":"cd25f8228973ccfdbed5749884feab387337fa00"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldBase, oldVer := updateAPIBase, AppVersion
	updateAPIBase = srv.URL
	defer func() { updateAPIBase, AppVersion = oldBase, oldVer }()

	AppVersion = "v0.5.0"
	if st := checkForUpdate(); st.Channel != "stable" || st.Latest != "v0.5.1" || !st.UpdateAvailable {
		t.Fatalf("stable newer: %+v", st)
	}
	AppVersion = "v0.5.1"
	if st := checkForUpdate(); st.UpdateAvailable {
		t.Fatalf("same version offered: %+v", st)
	}
	// An old release without binaries is ignored: follow dev.
	latest = old
	AppVersion = "dev-cd25f82"
	if st := checkForUpdate(); st.Channel != "dev" || st.UpdateAvailable {
		t.Fatalf("dev up to date: %+v", st)
	}
	// A dev build stays on dev even when a stable release exists.
	latest = stable
	if st := checkForUpdate(); st.Channel != "dev" || st.UpdateAvailable {
		t.Fatalf("dev build moved to stable: %+v", st)
	}
	AppVersion = "dev-1111111"
	if st := checkForUpdate(); !st.UpdateAvailable || st.Latest != "dev-cd25f82" {
		t.Fatalf("dev behind: %+v", st)
	}
}

func TestPanelListenAddrLoopbackWithDomain(t *testing.T) {
	if got := panelListenAddr(Config{ListenAddr: "0.0.0.0:18080"}); got != "0.0.0.0:18080" {
		t.Fatalf("IP mode changed: %s", got)
	}
	if got := panelListenAddr(Config{ListenAddr: "0.0.0.0:18080", PanelURL: "https://p.example.com"}); got != "127.0.0.1:18080" {
		t.Fatalf("domain mode: %s", got)
	}
	if got := panelListenAddr(Config{ListenAddr: ":18080", PanelURL: "https://p.example.com"}); got != "127.0.0.1:18080" {
		t.Fatalf("domain mode empty host: %s", got)
	}
}

func TestPCKIdleFlowsArePruned(t *testing.T) {
	c := &pckConn{flows: make(map[string]*pckFlow)}
	c.mu.Lock()
	for i := 0; i < pckFlowPruneAt; i++ {
		f := c.flowLocked("10.0.0.1:" + strconv.Itoa(40000+i))
		f.seen = time.Now().Add(-2 * pckFlowIdle)
	}
	c.flowLocked("10.0.0.1:50000")
	n := len(c.flows)
	c.mu.Unlock()
	if n != 1 {
		t.Fatalf("idle flows not pruned: %d left", n)
	}
}
