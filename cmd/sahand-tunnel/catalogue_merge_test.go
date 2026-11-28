package main

import "testing"

// Catalogue / defaults / normalize behaviour for the merged methods 16, 19, 28, 29, 30.
func TestMergedMethodsCatalogueDefaults(t *testing.T) {
	byID := map[int]TunnelConfig{}
	for _, tc := range defaultTunnelsForServer() {
		byID[tc.ID] = tc
	}
	want := map[int]string{16: "DNS Tunnel (dnstt-style, slow)", 19: "WebTransport", 28: "REALITY", 29: "Hysteria2-style QUIC", 30: "AnyTLS-style (padded TLS)"}
	for id, name := range want {
		tc, ok := byID[id]
		if !ok || tc.Name != name || !tc.Implemented {
			t.Fatalf("method %d: got %+v, want implemented %q", id, tc, name)
		}
	}
	if byID[19].WSPath != "/wt" {
		t.Fatalf("method 19 default ws_path = %q, want /wt", byID[19].WSPath)
	}
	if byID[22].WSPath != "/ws" {
		t.Fatalf("method 22 default ws_path = %q, want /ws", byID[22].WSPath)
	}
	if byID[16].DNSDomain == "" || byID[16].DNSResolver != "direct" {
		t.Fatalf("method 16 defaults: %+v", byID[16])
	}
	if byID[28].RealityDest == "" || byID[28].SNI != "" {
		t.Fatalf("method 28 defaults: %+v", byID[28])
	}
	if byID[30].AnyTLSPadding == "" || byID[30].SNI == "" {
		t.Fatalf("method 30 defaults: %+v", byID[30])
	}

	// Old configs: 19 without a path, 28 with the stale "sni" from the Custom TLS slot.
	old := []TunnelConfig{
		{ID: 19, ListenPort: 28019, ForwardPorts: "443"},
		{ID: 28, ListenPort: 28028, ForwardPorts: "443", SNI: "www.speedtest.net"},
		{ID: 22, ListenPort: 28022, ForwardPorts: "443", WSPath: "/custom"},
	}
	norm := map[int]TunnelConfig{}
	for _, tc := range normalizeTunnels(old) {
		norm[tc.ID] = tc
	}
	if norm[19].WSPath != "/wt" || wtPath(norm[19]) != "/wt" {
		t.Fatalf("normalized 19 ws_path = %q", norm[19].WSPath)
	}
	if norm[28].SNI != "" || norm[28].RealityDest == "" {
		t.Fatalf("normalized 28: sni=%q dest=%q", norm[28].SNI, norm[28].RealityDest)
	}
	if norm[22].WSPath != "/custom" {
		t.Fatalf("normalized 22 ws_path = %q", norm[22].WSPath)
	}
}
