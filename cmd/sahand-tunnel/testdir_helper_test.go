package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestMain points SAHAND_CONFIG at a throwaway directory for the whole test
// binary. Tests override it with t.Setenv, and t.Setenv restores this value
// afterwards, so a handler that persists config just after its test ended
// writes here instead of creating ./data/config.json in the source tree.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sahand-test-pkg-")
	if err == nil {
		_ = os.Setenv("SAHAND_CONFIG", filepath.Join(dir, "config.json"))
	}
	code := m.Run()
	if dir != "" {
		time.Sleep(100 * time.Millisecond)
		_ = os.RemoveAll(dir)
	}
	os.Exit(code)
}

// testTempDir is a t.TempDir() replacement for tests whose servers or
// handlers may still persist config (markPeerConnectedInbound, processIncomingSync,
// spoof bundle writes) for a moment after the test function returns.
// t.TempDir's strict cleanup turns that race into a spurious
// "TempDir RemoveAll cleanup: ... directory not empty" failure; this one
// retries the removal a few times and never fails the test.
func testTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sahand-test-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		for i := 0; i < 5; i++ {
			if os.RemoveAll(dir) == nil {
				if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = os.RemoveAll(dir)
	})
	return dir
}

// testSetTunnelByID replaces the tunnel with tc.ID in srv (tunnel lists are
// no longer indexed by ID-1 since slots were removed on 2026-12-17).
func testSetTunnelByID(srv *ServerPeer, tc TunnelConfig) {
	for i := range srv.Tunnels {
		if srv.Tunnels[i].ID == tc.ID {
			srv.Tunnels[i] = tc
			return
		}
	}
	panic("testSetTunnelByID: method not in tunnel list")
}
