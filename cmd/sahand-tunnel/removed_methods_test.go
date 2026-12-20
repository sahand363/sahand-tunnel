package main

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Methods 04, 06, 11, 12, 13, 14, 15, 17, 21 and 23 were removed on
// 2026-12-17. Old config.json files that still list them must load: the
// entries are skipped with a log warning and the remaining slots keep their
// IDs, ports and settings.
func TestOldConfigWithRemovedMethodsLoads(t *testing.T) {
	var old []TunnelConfig
	for id := 1; id <= 30; id++ {
		old = append(old, TunnelConfig{ID: id, Name: "old", ListenPort: 29000 + id, ForwardPorts: "4443", Enabled: id == 4 || id == 22})
	}
	cfg := Config{Role: "master", Servers: []ServerPeer{{ID: "peer-a", IP: "203.0.113.9", Tunnels: old}}}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(testTempDir(t), "config.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	removedWarnMu.Lock()
	removedWarnSeen = map[int]bool{}
	removedWarnMu.Unlock()

	loaded, ok, err := loadExistingConfig(path)
	if err != nil || !ok {
		t.Fatalf("old config did not load: %v", err)
	}
	ts := normalizeTunnels(loaded.Servers[0].Tunnels)
	if len(ts) != len(methodCatalogue) {
		t.Fatalf("got %d tunnels, want %d", len(ts), len(methodCatalogue))
	}
	byID := map[int]TunnelConfig{}
	for _, tc := range ts {
		byID[tc.ID] = tc
	}
	for id := range removedMethods {
		if _, present := byID[id]; present {
			t.Fatalf("removed method %d still present", id)
		}
		if !strings.Contains(logBuf.String(), "method "+twoDigits(id)) {
			t.Fatalf("no warning logged for removed method %d: %q", id, logBuf.String())
		}
	}
	if byID[22].ListenPort != 29022 || !byID[22].Enabled || byID[22].ForwardPorts != "4443" {
		t.Fatalf("surviving method 22 lost its settings: %+v", byID[22])
	}
	for _, id := range []int{31, 32, 33} {
		if tc := byID[id]; tc.Enabled || tc.ListenPort != 28000+id {
			t.Fatalf("new method %d defaults: %+v", id, tc)
		}
	}
	// Warned once per ID, not on every normalize.
	n := strings.Count(logBuf.String(), "method 04")
	_ = normalizeTunnels(loaded.Servers[0].Tunnels)
	if strings.Count(logBuf.String(), "method 04") != n {
		t.Fatal("warning repeated")
	}
	// The catalogue never contains a removed ID.
	for _, m := range methodCatalogue {
		if _, gone := removedMethods[m.ID]; gone {
			t.Fatalf("catalogue still lists removed method %d", m.ID)
		}
	}
	if !acceptSyncedTunnelCount(30) || !acceptSyncedTunnelCount(len(methodCatalogue)) || acceptSyncedTunnelCount(0) {
		t.Fatal("acceptSyncedTunnelCount")
	}
}

func twoDigits(id int) string {
	if id < 10 {
		return "0" + string(rune('0'+id))
	}
	return string(rune('0'+id/10)) + string(rune('0'+id%10))
}

// The pairing token keeps 30 ports indexed by method ID; an Agent places
// every slot (also 31–33, which are not in the token) on the Master's base.
func TestTokenPortsIndexedByMethodID(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	for i := range peer.Tunnels {
		peer.Tunnels[i].ListenPort = 29000 + peer.Tunnels[i].ID // second peer slot
	}
	stateMu.RLock()
	masterCfg := appCfg
	stateMu.RUnlock()
	tok, err := generatePeerToken(masterCfg, peer)
	if err != nil {
		t.Fatal(err)
	}
	tp, err := parseAndValidateToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if len(tp.Ports) != tokenPortSlots {
		t.Fatalf("token has %d ports", len(tp.Ports))
	}
	for id := 1; id <= 30; id++ {
		want := 29000 + id
		if _, gone := removedMethods[id]; gone {
			want = 28000 + id
		}
		if tp.Ports[id-1] != want {
			t.Fatalf("token port for method %d = %d, want %d", id, tp.Ports[id-1], want)
		}
	}

	// Agent side: ports by ID, 31–33 on the same base.
	fp, err := ComputeSigningKeyFingerprint(masterCfg.MasterSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SAHAND_CONFIG", filepath.Join(testTempDir(t), "agent_config.json"))
	agentCfg := Config{Role: "agent", NodeID: peer.ID, PanelPort: 18082, ListenAddr: ":18082", AdminUsername: "admin"}
	if _, err := ensureCryptoMaterial(&agentCfg); err != nil {
		t.Fatal(err)
	}
	paired, err := VerifyAndEstablishInitialTrust(&agentCfg, "127.0.0.1", tok, fp)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range paired.Tunnels {
		if tc.ListenPort != 29000+tc.ID {
			t.Fatalf("agent port for method %d = %d, want %d", tc.ID, tc.ListenPort, 29000+tc.ID)
		}
	}
}
