package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func setupSpoofNativeTestEnv(t *testing.T) (ServerPeer, TunnelConfig, TunnelConfig) {
	t.Helper()
	peer, _ := setupWSSTestEnv(t)
	var m26, m27 TunnelConfig
	for _, tc := range peer.Tunnels {
		if tc.ID == 26 {
			m26 = tc
		}
		if tc.ID == 27 {
			m27 = tc
		}
	}
	if m26.ID != 26 || m26.Name != "Spoof + WireGuard" {
		t.Fatalf("Method 26 (Spoof + WireGuard) missing or modified")
	}
	if m27.ID != 27 || m27.Name != "Spoof Pipe (external spoof-tunnel core)" || !m27.Implemented {
		t.Fatalf("Method 27 (Spoof Pipe) not properly initialized: %+v", m27)
	}
	return peer, m26, m27
}

// Simulates the bidirectional UDP datagram pipe provided by `spoof run -c`:
// Listens on `127.0.0.1:corePort` (Master side) and forwards every UDP datagram
// to `127.0.0.1:adapterPort` (Agent side), and forwards replies back.
func startSimulatedSpoofUDPPipe(t *testing.T) (corePort int, adapterPort int, closeFn func()) {
	t.Helper()
	adapterPort = allocateFreeUDPPort(t)
	coreAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}
	coreConn, err := net.ListenUDP("udp", coreAddr)
	if err != nil {
		t.Fatalf("ListenUDP coreConn failed: %v", err)
	}
	corePort = coreConn.LocalAddr().(*net.UDPAddr).Port

	adapterAddr, _ := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(adapterPort)))
	upstreamConn, err := net.DialUDP("udp", nil, adapterAddr)
	if err != nil {
		_ = coreConn.Close()
		t.Fatalf("DialUDP adapterAddr failed: %v", err)
	}

	var lastClientMu sync.RWMutex
	var lastClientAddr *net.UDPAddr

	go func() {
		buf := make([]byte, 65535)
		for {
			n, cliAddr, rErr := coreConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			lastClientMu.Lock()
			lastClientAddr = cloneUDPAddr(cliAddr)
			lastClientMu.Unlock()
			_, _ = upstreamConn.Write(buf[:n])
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, rErr := upstreamConn.Read(buf)
			if rErr != nil {
				return
			}
			lastClientMu.RLock()
			dst := lastClientAddr
			lastClientMu.RUnlock()
			if dst != nil {
				_, _ = coreConn.WriteToUDP(buf[:n], dst)
			}
		}
	}()

	return corePort, adapterPort, func() {
		_ = coreConn.Close()
		_ = upstreamConn.Close()
	}
}

func TestMethod27IsolationFromMethod26AndBundleExchange(t *testing.T) {
	tmpDir := testTempDir(t)
	origM26Dir := spoofDir
	origM27Dir := spoofM27Dir
	origWG26Dir := wgConfDir
	origWG27Dir := wgM27ConfDir

	spoofDir = filepath.Join(tmpDir, "spoof-m26")
	spoofM27Dir = filepath.Join(tmpDir, "spoof-m27")
	wgConfDir = filepath.Join(tmpDir, "wg")
	wgM27ConfDir = wgConfDir
	defer func() {
		spoofDir = origM26Dir
		spoofM27Dir = origM27Dir
		wgConfDir = origWG26Dir
		wgM27ConfDir = origWG27Dir
	}()

	_, m26, m27 := setupSpoofNativeTestEnv(t)

	// 1. Verify complete resource isolation between Method 26 and Method 27
	if m26.ListenPort == m27.ListenPort || m26.ForwardPorts == m27.ForwardPorts {
		t.Fatalf("Method 26 and Method 27 ports collide: m26=%d/%s m27=%d/%s",
			m26.ListenPort, m26.ForwardPorts, m27.ListenPort, m27.ForwardPorts)
	}
	if m26.SpoofWG.SpoofListenPort == m27.SpoofNative.SpoofListenPort ||
		m26.SpoofWG.RecvPort == m27.SpoofNative.RecvPort ||
		m26.SpoofWG.CorePort == m27.SpoofNative.CorePort ||
		m26.SpoofWG.WGInterface == m27.SpoofNative.WGInterface ||
		m26.SpoofWG.WGLocalIP == m27.SpoofNative.WGLocalIP {
		t.Fatalf("Method 26 and Method 27 internal spoof/WG defaults collide")
	}

	// 2. Test Method 27 bundle round-trip across all 4 modes ("pure", "wireguard", "quic", "noise")
	for _, mode := range []string{"pure", "wireguard", "quic", "noise"} {
		localCfg := defaultSpoofNativeConfig()
		localCfg.Role = "local"
		localCfg.Mode = mode
		localCfg.StrictRealSpoof = true
		localCfg.LocalPublicIP = "203.0.113.10"
		localCfg.PeerPublicIP = "198.51.100.20"
		localCfg.SpoofIPs = []string{"8.8.8.8", "1.1.1.1"}
		localCfg.SendTransport = "tcp"
		localCfg.RecvTransport = "icmp"

		bStr, err := makeSpoofNativeBundle(localCfg, "")
		if err != nil {
			t.Fatalf("makeSpoofNativeBundle(%s) failed: %v", mode, err)
		}
		if !strings.HasPrefix(bStr, "m27spf1_") {
			t.Fatalf("expected m27spf1_ prefix for mode %s, got %q", mode, bStr)
		}

		// Ensure Method 26 rejects Method 27 bundles and vice versa
		if _, err := importSpoofWGBundle(bStr, nil); err == nil {
			t.Fatalf("Method 26 should reject Method 27 m27spf1_ bundle")
		}

		imported, err := importSpoofNativeBundle(bStr, &SpoofNativeConfig{SpoofIPs: []string{"9.9.9.9"}})
		if err != nil {
			t.Fatalf("importSpoofNativeBundle(%s) failed: %v", mode, err)
		}
		if imported.Role != "remote" || imported.Mode != mode {
			t.Fatalf("imported role/mode mismatch: role=%s mode=%s", imported.Role, imported.Mode)
		}
		if imported.SendTransport != "icmp" || imported.RecvTransport != "tcp" {
			t.Fatalf("expected mirrored transports icmp/tcp, got %s/%s", imported.SendTransport, imported.RecvTransport)
		}
		if mode == "wireguard" && (imported.WGPubKey != localCfg.WGPeerPub || imported.WGPeerPub != localCfg.WGPubKey) {
			t.Fatalf("WireGuard keys did not cross-match in mode=wireguard")
		}
		if mode == "noise" && (imported.NoisePubKey != localCfg.NoisePeerPub || imported.NoisePeerPub != localCfg.NoisePubKey) {
			t.Fatalf("Noise keys did not cross-match in mode=noise")
		}

		// 3. Verify config file isolation
		if err := writeSpoofNativeConfigs(localCfg); err != nil {
			t.Fatalf("writeSpoofNativeConfigs(%s) failed: %v", mode, err)
		}
		if _, err := os.Stat(spoofM27CoreConfigPath()); err != nil {
			t.Fatalf("Method 27 config.json was not written: %v", err)
		}
		if _, err := os.Stat(spoofCoreConfigPath()); err == nil {
			t.Fatalf("Method 27 erroneously wrote into Method 26 directory %s", spoofDir)
		}
		if mode == "pure" {
			if _, err := os.Stat(spoofM27WGConfPath(localCfg.WGInterface)); err == nil {
				t.Fatalf("Pure Spoof mode must NOT write a WireGuard config file")
			}
		} else if mode == "wireguard" {
			if _, err := os.Stat(spoofM27WGConfPath(localCfg.WGInterface)); err != nil {
				t.Fatalf("WireGuard mode failed to write %s: %v", localCfg.WGInterface, err)
			}
		}
	}
}

func TestMethod27PureAndNoiseAdaptersStrictVerificationAndForwarding(t *testing.T) {
	peer, m26, m27 := setupSpoofNativeTestEnv(t)

	tcpTargetPort, closeTCP := startLocalTCPEchoTarget(t)
	defer closeTCP()

	udpTargetAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	udpTargetConn, err := net.ListenUDP("udp", udpTargetAddr)
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer udpTargetConn.Close()
	udpTargetPort := udpTargetConn.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 8192)
		for {
			n, addr, rErr := udpTargetConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			_, _ = udpTargetConn.WriteToUDP(buf[:n], addr)
		}
	}()

	// Also start Method 26 simultaneously to prove zero interference
	m26.ListenPort = allocateFreeTCPPort(t)
	m26Ln, err := startSpoofWGServerListener(peer, m26)
	if err != nil {
		t.Fatalf("Method 26 startSpoofWGServerListener failed: %v", err)
	}
	defer func() {
		_ = m26Ln.Close()
		stopSpoofWGPeerResources(peer.ID)
	}()

	for _, mode := range []string{"pure", "noise", "quic"} {
		corePort, adapterPort, closePipe := startSimulatedSpoofUDPPipe(t)

		m27.ListenPort = allocateFreeUDPPort(t)
		m27.Enabled = true
		m27.ForwardPorts = strconv.Itoa(tcpTargetPort) + "," + strconv.Itoa(udpTargetPort)
		m27.SpoofNative = defaultSpoofNativeConfig()
		m27.SpoofNative.Mode = mode
		m27.SpoofNative.StrictRealSpoof = true
		m27.SpoofNative.SpoofIPs = []string{"8.8.8.8"}
		m27.SpoofNative.CorePort = corePort
		m27.SpoofNative.AdapterPort = adapterPort

		stateMu.Lock()
		testSetTunnelByID(&appCfg.Servers[0], m27)
		peer = appCfg.Servers[0]
		stateMu.Unlock()

		tLn, uConn, err := startSpoofNativeServer(peer, m27)
		if err != nil {
			closePipe()
			t.Fatalf("startSpoofNativeServer(%s) failed: %v", mode, err)
		}

		// 1. Verify end-to-end probe over simulated Spoof Pipe succeeds in Strict Mode
		res := probeSpoofNative(peer, m27, "master-node-01")
		if !res.Success {
			closePipe()
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("probeSpoofNative(%s) over Spoof Pipe failed: %s", mode, res.ErrorReason)
		}

		health := querySpoofNativeRuntimeHealth(peer.ID, m27.SpoofNative)
		if !health.RealSpoofActive || health.ConnectionState != "REAL SPOOF ACTIVE" {
			closePipe()
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("expected REAL SPOOF ACTIVE for mode %s, got state=%q badge=%q",
				mode, health.ConnectionState, health.StatusBadge)
		}

		// 2. Verify Parity Sync over Spoof Pipe
		if !pushSpoofNativeParitySync(peer, m27, res.LatencyMS) {
			closePipe()
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("pushSpoofNativeParitySync(%s) failed", mode)
		}

		// 3. Verify TCP stream forwarding over Spoof Pipe
		entryLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			closePipe()
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("entryLn failed: %v", err)
		}
		go acceptTrafficEntryLoop(entryLn, peer, m27, strconv.Itoa(tcpTargetPort))

		cli, err := net.DialTimeout("tcp", entryLn.Addr().String(), 4*time.Second)
		if err != nil {
			_ = entryLn.Close()
			closePipe()
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("DialTimeout entryLn(%s) failed: %v", mode, err)
		}
		_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
		msg := make([]byte, 8192)
		_, _ = io.ReadFull(rand.Reader, msg)
		go func() {
			_, _ = cli.Write(msg)
		}()
		echoed := make([]byte, len(msg))
		if _, err := io.ReadFull(cli, echoed); err != nil || !bytes.Equal(msg, echoed) {
			_ = cli.Close()
			_ = entryLn.Close()
			closePipe()
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("Method 27 (%s) TCP echo mismatch: err=%v", mode, err)
		}
		_ = cli.Close()
		_ = entryLn.Close()

		// 4. Verify Strict Real Spoof blocks direct fallback when the Spoof Pipe is closed!
		closePipe()
		strictFailRes := probeSpoofNative(peer, m27, "master-node-01")
		if strictFailRes.Success {
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("StrictRealSpoof=true MUST fail when Spoof Pipe is down (mode=%s), but succeeded!", mode)
		}

		// 5. Verify Method 26 still works simultaneously without any impact
		if m26Res := probeSpoofWG(peer, m26, "master-node-01"); !m26Res.Success {
			stopSpoofNativePeerResources(peer.ID)
			t.Fatalf("Method 26 probe failed while Method 27 was active: %s", m26Res.ErrorReason)
		}

		if tLn != nil {
			_ = tLn.Close()
		}
		if uConn != nil {
			_ = uConn.Close()
		}
		stopSpoofNativePeerResources(peer.ID)
	}
}

// ---------------------------------------------------------------------------
// Security regression tests (loopback only; none of these send spoofed packets)
// ---------------------------------------------------------------------------

func TestMethod27InputValidationBlocksInjection(t *testing.T) {
	tmpDir := testTempDir(t)
	origM27Dir, origWG27Dir := spoofM27Dir, wgM27ConfDir
	spoofM27Dir = filepath.Join(tmpDir, "spoof-m27")
	wgM27ConfDir = filepath.Join(tmpDir, "wg")
	defer func() { spoofM27Dir, wgM27ConfDir = origM27Dir, origWG27Dir }()

	for _, bad := range []string{"", "../../etc/cron.d/x", "a/b", "-wg", "..", "wg0\nPostUp", "abcdefghijklmnop", "wg 0"} {
		if spoofM27IfaceOK(bad) {
			t.Fatalf("interface name %q must be rejected", bad)
		}
	}
	for _, good := range []string{"wg-spoof27", "wg0", "wg_a.b+c=d"} {
		if !spoofM27IfaceOK(good) {
			t.Fatalf("interface name %q must be accepted", good)
		}
	}

	cfg := defaultSpoofNativeConfig()
	cfg.WGInterface = "../../etc/cron.d/evil"
	applySpoofNativeRoleDefaults(cfg)
	if cfg.WGInterface != spoofM27Iface {
		t.Fatalf("bad interface name not reset, got %q", cfg.WGInterface)
	}

	// Build a valid bundle, then tamper with it.
	local := defaultSpoofNativeConfig()
	local.Role = "local"
	local.Mode = "pure"
	local.LocalPublicIP = "203.0.113.10"
	local.PeerPublicIP = "198.51.100.20"
	local.SpoofIPs = []string{"8.8.8.8"}
	bStr, err := makeSpoofNativeBundle(local, "")
	if err != nil {
		t.Fatalf("makeSpoofNativeBundle: %v", err)
	}
	tamper := func(field string, val any) string {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(bStr, "m27spf1_"))
		if err != nil {
			t.Fatalf("decode bundle: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal bundle: %v", err)
		}
		m[field] = val
		out, _ := json.Marshal(m)
		return "m27spf1_" + base64.RawURLEncoding.EncodeToString(out)
	}
	if _, err := importSpoofNativeBundle(tamper("wg_if", "../../etc/cron.d/x"), nil); err == nil {
		t.Fatalf("bundle with path-traversal interface name must be rejected")
	}
	// A pure-mode bundle used to accept any iran_wg_pub; a newline there would
	// later become a root PostUp line in wg-quick once the mode is switched.
	if _, err := importSpoofNativeBundle(tamper("iran_wg_pub", local.WGPubKey+"\nPostUp=touch/tmp/pwn"), nil); err == nil {
		t.Fatalf("bundle with multi-line WireGuard key must be rejected")
	}
	if _, err := importSpoofNativeBundle(bStr, nil); err != nil {
		t.Fatalf("untampered bundle must import: %v", err)
	}

	wg := defaultSpoofNativeConfig()
	wg.Role = "local"
	wg.Mode = "wireguard"
	wg.PeerPublicIP = "198.51.100.20"
	wg.SpoofIPs = []string{"8.8.8.8"}
	_ = ensureSpoofNativeKeys(wg)
	wg.WGPeerPub = wg.WGPeerPub + "\nPostUp = id"
	if err := validateSpoofNativeReady(wg); err == nil {
		t.Fatalf("validateSpoofNativeReady must reject a malformed WireGuard key")
	}
	if err := writeSpoofNativeConfigs(wg); err == nil {
		t.Fatalf("writeSpoofNativeConfigs must refuse a malformed WireGuard key")
	}
	if _, err := os.Stat(spoofM27WGConfPath(wg.WGInterface)); err == nil {
		t.Fatalf("no WireGuard config may be written for a malformed key")
	}
}

func TestMethod27FailsClosedWithoutVerifiedBinary(t *testing.T) {
	if _, binOK, shaOK := findSpoofBinaryPath(); binOK && shaOK {
		t.Skip("a hash-verified spoof binary is installed on this host")
	}
	tmpDir := testTempDir(t)
	origM27Dir, origWG27Dir := spoofM27Dir, wgM27ConfDir
	spoofM27Dir = filepath.Join(tmpDir, "spoof-m27")
	wgM27ConfDir = filepath.Join(tmpDir, "wg")
	defer func() { spoofM27Dir, wgM27ConfDir = origM27Dir, origWG27Dir }()

	for _, strict := range []bool{true, false} {
		cfg := defaultSpoofNativeConfig()
		cfg.Role = "local"
		cfg.StrictRealSpoof = strict
		cfg.PeerPublicIP = "198.51.100.20"
		cfg.SpoofIPs = []string{"8.8.8.8"}
		cfg.ServiceEnabled = true
		msg, err := applyLinuxSpoofNativeServices(cfg)
		if err == nil {
			t.Fatalf("strict=%v: must fail without a verified spoof binary, got %q", strict, msg)
		}
		if !strings.Contains(err.Error(), "spoof") || cfg.ServiceEnabled {
			t.Fatalf("strict=%v: unclear error or service left enabled: %v", strict, err)
		}
	}
	h := querySpoofNativeRuntimeHealth("no-such-peer", defaultSpoofNativeConfig())
	if h.RealSpoofActive || !strings.Contains(h.StatusBadge, "UNAVAILABLE") {
		t.Fatalf("health must report the binary as unavailable, got %q", h.StatusBadge)
	}
}

func m27TestSeal(sess *spoofM27NoiseSession, frame []byte) []byte {
	seq := sess.sendNonce.Add(1)
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[0:4], sess.sessionID)
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	hdr := make([]byte, 13)
	hdr[0] = m27NoisePacket
	binary.BigEndian.PutUint32(hdr[1:5], sess.sessionID)
	binary.BigEndian.PutUint64(hdr[5:13], seq)
	return append(hdr, sess.sendAEAD.Seal(nil, nonce[:], frame, hdr)...)
}

func m27TestInit(subKey []byte, ts int64) []byte {
	initPkt := make([]byte, 1+4+32+8+32)
	initPkt[0] = m27NoiseInit
	binary.BigEndian.PutUint32(initPkt[1:5], 0x01020304)
	_, _ = rand.Read(initPkt[5:37])
	binary.BigEndian.PutUint64(initPkt[37:45], uint64(ts))
	mac := hmac.New(sha256.New, subKey)
	_, _ = mac.Write(initPkt[0:45])
	copy(initPkt[45:77], mac.Sum(nil))
	return initPkt
}

func m27TestGotReply(t *testing.T, c *net.UDPConn, pkt []byte) bool {
	t.Helper()
	if _, err := c.Write(pkt); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	return err == nil && n > 0
}

func TestMethod27UDPEnvelopeRejectsBareFramesAndReplays(t *testing.T) {
	peer, _, m27 := setupSpoofNativeTestEnv(t)
	m27.ListenPort = allocateFreeUDPPort(t)
	m27.Enabled = true
	m27.SpoofNative = defaultSpoofNativeConfig()
	m27.SpoofNative.Mode = "pure"
	m27.SpoofNative.StrictRealSpoof = true
	m27.SpoofNative.SpoofIPs = []string{"8.8.8.8"}
	m27.SpoofNative.AdapterPort = allocateFreeUDPPort(t)
	tLn, uConn, err := startSpoofNativeServer(peer, m27)
	if err != nil {
		t.Fatalf("startSpoofNativeServer: %v", err)
	}
	defer stopSpoofNativePeerResources(peer.ID)
	if tLn != nil || uConn != nil {
		t.Fatalf("strict pure mode must not expose a public fallback socket")
	}

	stateMu.RLock()
	cfg := appCfg
	stateMu.RUnlock()
	subKey, err := derivePeerSubKey(cfg, peer, "sahand-method27-native-v1")
	if err != nil {
		t.Fatalf("derivePeerSubKey: %v", err)
	}
	pipeAddr, _ := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m27.SpoofNative.AdapterPort)))
	c, err := net.DialUDP("udp", nil, pipeAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer c.Close()

	// 1. Bare HMAC frames (the old "pure" wire format) are not answered.
	if m27TestGotReply(t, c, encodeM27Datagram(subKey, m27FrameTypePing, 1, 1, 1, []byte("x"))) {
		t.Fatalf("bare (non-AEAD) frame must be dropped")
	}
	// 2. A fresh Init is answered once; the identical Init replayed is not.
	init := m27TestInit(subKey, time.Now().Unix())
	if !m27TestGotReply(t, c, init) {
		t.Fatalf("fresh Init must be answered")
	}
	if m27TestGotReply(t, c, init) {
		t.Fatalf("replayed Init must be dropped")
	}
	// 3. A stale Init (outside the clock-skew window) is not answered.
	if m27TestGotReply(t, c, m27TestInit(subKey, time.Now().Unix()-3*carrierAuthSkewSec)) {
		t.Fatalf("stale Init must be dropped")
	}
	// 4. A real session works, and a replayed sealed packet is dropped.
	sess, err := performM27NoiseClientHandshake(c, subKey, 2*time.Second)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	ping := m27TestSeal(sess, encodeM27Datagram(subKey, m27FrameTypePing, 1, 1, 1, []byte("challenge")))
	if !m27TestGotReply(t, c, ping) {
		t.Fatalf("sealed ping must be answered")
	}
	if m27TestGotReply(t, c, ping) {
		t.Fatalf("replayed sealed packet must be dropped")
	}
	// 5. A SYN for a port outside ForwardPorts gets FIN, never SYN-ACK.
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := sendM27FrameOverConn(c, sess, encodeM27Datagram(subKey, m27FrameTypeSyn, 77, 0, 1, nil)); err != nil {
		t.Fatalf("send SYN: %v", err)
	}
	pType, _, _, _, _, err := readM27FrameFromConn(c, sess, subKey)
	if err != nil || pType != m27FrameTypeFin {
		t.Fatalf("SYN to an unauthorized port must be refused with FIN, got type=%d err=%v", pType, err)
	}
	// 6. Parity sync carrying a forged peer ID gets no reply.
	forged, _ := json.Marshal(SyncPacket{Type: "parity_sync", SenderID: "x", PeerID: "someone-else"})
	if m27TestGotReply(t, c, m27TestSeal(sess, encodeM27Datagram(subKey, m27FrameTypeSyncReq, 2, 1, 1, forged))) {
		t.Fatalf("sync with a forged peer ID must be dropped")
	}
}

func m27TestOverlay(t *testing.T, addr string, hdr m27WGOverlayHeader) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial overlay: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	raw, _ := json.Marshal(hdr)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(raw)))
	_, _ = conn.Write(l[:])
	_, _ = conn.Write(raw)
	var st [1]byte
	if _, err := io.ReadFull(conn, st[:]); err != nil {
		return conn, 0xFF
	}
	return conn, st[0]
}

func TestMethod27WireGuardOverlayAuth(t *testing.T) {
	peer, _, m27 := setupSpoofNativeTestEnv(t)
	tcpTargetPort, closeTCP := startLocalTCPEchoTarget(t)
	defer closeTCP()
	m27.ListenPort = allocateFreeTCPPort(t)
	m27.Enabled = true
	m27.ForwardPorts = strconv.Itoa(tcpTargetPort)
	m27.SpoofNative = defaultSpoofNativeConfig()
	m27.SpoofNative.Mode = "wireguard"
	m27.SpoofNative.StrictRealSpoof = true
	m27.SpoofNative.SpoofIPs = []string{"8.8.8.8"}
	m27.SpoofNative.WGPeerIP = "127.0.0.1" // loopback stands in for the overlay peer address
	if _, _, err := startSpoofNativeServer(peer, m27); err != nil {
		t.Fatalf("startSpoofNativeServer: %v", err)
	}
	defer stopSpoofNativePeerResources(peer.ID)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(m27.ListenPort))

	stateMu.RLock()
	cfg := appCfg
	stateMu.RUnlock()
	subKey, _ := derivePeerSubKey(cfg, peer, "sahand-method27-native-v1")
	sign := func(h m27WGOverlayHeader) m27WGOverlayHeader {
		tok, err := carrierSignToken(subKey, m27OverlayAuthLabel, m27OverlayPurpose(h))
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		h.Token = tok
		return h
	}
	base := m27WGOverlayHeader{Magic: m27OverlayMagic, Cmd: m27OverlayCmdProbe, PeerID: peer.ID, TargetPort: m27.ListenPort}

	good := sign(base)
	conn, st := m27TestOverlay(t, addr, good)
	if st != 0x00 {
		t.Fatalf("valid probe header rejected (code %d)", st)
	}
	challenge := []byte("0123456789abcdef")
	_, _ = conn.Write(challenge)
	echo := make([]byte, 16)
	if _, err := io.ReadFull(conn, echo); err != nil || !bytes.Equal(echo, challenge) {
		t.Fatalf("probe echo failed: %v", err)
	}
	_ = conn.Close()

	if conn, st := m27TestOverlay(t, addr, good); st != 0x01 {
		_ = conn.Close()
		t.Fatalf("replayed overlay header must be rejected, got code %d", st)
	} else {
		_ = conn.Close()
	}
	tampered := sign(base)
	tampered.TimeHdr = "1|0|UTC" // the time header is covered by the token now
	if conn, st := m27TestOverlay(t, addr, tampered); st != 0x01 {
		_ = conn.Close()
		t.Fatalf("header with altered time header must be rejected, got code %d", st)
	} else {
		_ = conn.Close()
	}
	otherPeer := base
	otherPeer.PeerID = "not-the-bound-peer"
	if conn, st := m27TestOverlay(t, addr, sign(otherPeer)); st != 0x01 {
		_ = conn.Close()
		t.Fatalf("header for another peer ID must be rejected, got code %d", st)
	} else {
		_ = conn.Close()
	}

	tcpBad := base
	tcpBad.Cmd = m27OverlayCmdTCP
	tcpBad.TargetPort = 1
	if conn, st := m27TestOverlay(t, addr, sign(tcpBad)); st != 0x03 {
		_ = conn.Close()
		t.Fatalf("TCP to a port outside ForwardPorts must be refused (0x03), got %d", st)
	} else {
		_ = conn.Close()
	}
	tcpOK := base
	tcpOK.Cmd = m27OverlayCmdTCP
	tcpOK.TargetPort = tcpTargetPort
	conn, st = m27TestOverlay(t, addr, sign(tcpOK))
	if st != 0x00 {
		t.Fatalf("TCP to an allowed port refused (code %d)", st)
	}
	_, _ = conn.Write([]byte("hello"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello" {
		t.Fatalf("overlay TCP echo failed: %v", err)
	}
	_ = conn.Close()

	syncHdr := base
	syncHdr.Cmd = m27OverlayCmdSync
	conn, st = m27TestOverlay(t, addr, sign(syncHdr))
	if st != 0x00 {
		t.Fatalf("sync header rejected (code %d)", st)
	}
	forged, _ := json.Marshal(SyncPacket{Type: "parity_sync", SenderID: "x", PeerID: "someone-else"})
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(forged)))
	_, _ = conn.Write(l[:])
	_, _ = conn.Write(forged)
	if _, err := io.ReadFull(conn, l[:]); err == nil {
		t.Fatalf("sync with a forged peer ID must get no response")
	}
	_ = conn.Close()
}

func TestMethod27StreamBuffersAreBounded(t *testing.T) {
	rb := newM27StreamReorderBuffer()
	for seq := uint32(2); seq < 5000; seq++ {
		rb.InsertAndDrain(seq, []byte{1})
	}
	if len(rb.pending) > m27MaxPendingChunks {
		t.Fatalf("reorder buffer grew to %d entries (cap %d)", len(rb.pending), m27MaxPendingChunks)
	}
	if out := rb.InsertAndDrain(1, []byte{1}); len(out) == 0 {
		t.Fatalf("the in-order chunk must still be delivered")
	}

	st := &spoofM27Stream{id: 1, rxCh: make(chan []byte, 1), reorder: newM27StreamReorderBuffer()}
	done := make(chan struct{})
	go func() {
		st.deliverInOrder(1, []byte("a"))
		st.deliverInOrder(2, []byte("b")) // channel full: must not block
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("deliverInOrder blocked on a full stream channel")
	}
	if !st.closed.Load() {
		t.Fatalf("an overflowing stream must be closed")
	}
}
