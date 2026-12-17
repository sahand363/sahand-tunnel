package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func setupNoiseStealthTestEnv(t *testing.T) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, _ := setupWSSTestEnv(t)
	var noiseTC TunnelConfig
	for _, tc := range peer.Tunnels {
		if tc.ID == 10 {
			noiseTC = tc
			break
		}
	}
	if noiseTC.ID != 10 {
		t.Fatalf("Method 10 (Noise TCP Stealth) not found in defaultTunnelsForServer")
	}
	return peer, noiseTC
}

func TestPart2NoiseIKpsk2HandshakeAndPeerStaticVerification(t *testing.T) {
	masterPrivHex, masterPubHex, err := generateX25519KeypairHex()
	if err != nil {
		t.Fatalf("generateX25519KeypairHex master failed: %v", err)
	}
	agentPrivHex, agentPubHex, err := generateX25519KeypairHex()
	if err != nil {
		t.Fatalf("generateX25519KeypairHex agent failed: %v", err)
	}

	mPriv, _ := decodeHexExact(masterPrivHex, 32)
	mPub, _ := decodeHexExact(masterPubHex, 32)
	aPriv, _ := decodeHexExact(agentPrivHex, 32)
	aPub, _ := decodeHexExact(agentPubHex, 32)

	psk := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, psk)
	prologue := []byte("SAHAND-NOISE-IKPSK2-V2|test-peer-01")

	initHS, err := newNoiseIKpsk2HandshakeState(noiseIKpsk2Config{
		Initiator:     true,
		Prologue:      prologue,
		StaticKeypair: noiseDHKey{Private: mPriv, Public: mPub},
		PeerStatic:    aPub,
		PresharedKey:  psk,
	})
	if err != nil {
		t.Fatalf("newNoiseIKpsk2HandshakeState initiator failed: %v", err)
	}

	respHS, err := newNoiseIKpsk2HandshakeState(noiseIKpsk2Config{
		Initiator:     false,
		Prologue:      prologue,
		StaticKeypair: noiseDHKey{Private: aPriv, Public: aPub},
		PresharedKey:  psk,
	})
	if err != nil {
		t.Fatalf("newNoiseIKpsk2HandshakeState responder failed: %v", err)
	}

	// 1. Initiator writes Message 1 (`-> e, es, s, ss`)
	msg1, _, _, err := initHS.WriteMessage([]byte("hello-from-initiator"))
	if err != nil {
		t.Fatalf("initHS.WriteMessage failed: %v", err)
	}

	// 2. Responder reads Message 1 and verifies PeerStatic() == mPub
	p1, _, _, err := respHS.ReadMessage(msg1)
	if err != nil {
		t.Fatalf("respHS.ReadMessage failed: %v", err)
	}
	if string(p1) != "hello-from-initiator" {
		t.Fatalf("unexpected msg1 payload: %q", string(p1))
	}
	if !bytes.Equal(respHS.PeerStatic(), mPub) {
		t.Fatalf("respHS.PeerStatic() did not match initiator's static public key")
	}

	// 3. Responder writes Message 2 (`<- e, ee, se, psk`) and splits transport keys
	msg2, respCSI2R, respCSR2I, err := respHS.WriteMessage([]byte("ack-from-responder"))
	if err != nil {
		t.Fatalf("respHS.WriteMessage failed: %v", err)
	}

	// 4. Initiator reads Message 2 and splits transport keys
	p2, initCSI2R, initCSR2I, err := initHS.ReadMessage(msg2)
	if err != nil {
		t.Fatalf("initHS.ReadMessage failed: %v", err)
	}
	if string(p2) != "ack-from-responder" {
		t.Fatalf("unexpected msg2 payload: %q", string(p2))
	}
	if !bytes.Equal(initHS.PeerStatic(), aPub) {
		t.Fatalf("initHS.PeerStatic() did not match responder's static public key")
	}
	if initHS.ChannelBinding() != respHS.ChannelBinding() {
		t.Fatalf("channel binding transcript hashes did not match")
	}

	// 5. Verify directional transport CipherStates (Initiator -> Responder and Responder -> Initiator)
	ct1, err := initCSI2R.EncryptWithAd([]byte("aad1"), []byte("secret-i2r"))
	if err != nil {
		t.Fatalf("initCSI2R.EncryptWithAd failed: %v", err)
	}
	pt1, err := respCSI2R.DecryptWithAd([]byte("aad1"), ct1)
	if err != nil || string(pt1) != "secret-i2r" {
		t.Fatalf("respCSI2R.DecryptWithAd failed: %v", err)
	}

	// Reflection check: Initiator's own receive cipher (initCSR2I) must reject frames encrypted by initCSI2R
	if _, err := initCSR2I.DecryptWithAd([]byte("aad1"), ct1); err == nil {
		t.Fatalf("expected directional key separation to reject reflected transport frame")
	}

	// Verify Responder -> Initiator direction works
	ct2, err := respCSR2I.EncryptWithAd([]byte("aad2"), []byte("secret-r2i"))
	if err != nil {
		t.Fatalf("respCSR2I.EncryptWithAd failed: %v", err)
	}
	pt2, err := initCSR2I.DecryptWithAd([]byte("aad2"), ct2)
	if err != nil || string(pt2) != "secret-r2i" {
		t.Fatalf("initCSR2I.DecryptWithAd failed: %v", err)
	}

	// 6. Wrong PSK must fail handshake authentication at Message 2
	wrongPSK := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, wrongPSK)
	initWrongPSK, _ := newNoiseIKpsk2HandshakeState(noiseIKpsk2Config{
		Initiator:     true,
		Prologue:      prologue,
		StaticKeypair: noiseDHKey{Private: mPriv, Public: mPub},
		PeerStatic:    aPub,
		PresharedKey:  wrongPSK,
	})
	respWrongPSK, _ := newNoiseIKpsk2HandshakeState(noiseIKpsk2Config{
		Initiator:     false,
		Prologue:      prologue,
		StaticKeypair: noiseDHKey{Private: aPriv, Public: aPub},
		PresharedKey:  psk,
	})
	m1W, _, _, _ := initWrongPSK.WriteMessage([]byte("hello"))
	_, _, _, _ = respWrongPSK.ReadMessage(m1W)
	m2W, _, _, _ := respWrongPSK.WriteMessage([]byte("ack"))
	if _, _, _, err := initWrongPSK.ReadMessage(m2W); err == nil {
		t.Fatalf("expected mismatched PSK to fail Noise_IKpsk2 Message 2 authentication")
	}
}

func TestPart2BootstrapStaticKeyDiscoveryAndBidirectionalForwarding(t *testing.T) {
	peer, tc := setupNoiseStealthTestEnv(t)

	targetPort, closeTarget := startLocalTCPEchoTarget(t)
	defer closeTarget()

	tc.ListenPort = allocateFreeTCPPort(t)
	tc.Enabled = true
	tc.ForwardPorts = strconv.Itoa(targetPort)

	stateMu.Lock()
	appCfg.Servers[0].AgentNoiseStaticPublicKey = ""
	testSetTunnelByID(&appCfg.Servers[0], tc)
	peer = appCfg.Servers[0]
	stateMu.Unlock()

	ln, err := startNoiseStealthServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startNoiseStealthServerListener failed: %v", err)
	}
	defer func() {
		_ = ln.Close()
		stopNoiseStealthPeerResources(peer.ID)
	}()

	// 1. Probe triggers authenticated static-key bootstrap -> registers AgentNoiseStaticPublicKey -> completes Noise_IKpsk2 probe
	probeRes := probeNoiseStealth(peer, tc, "master-node-01")
	if !probeRes.Success {
		t.Fatalf("expected probeNoiseStealth with automatic static-key bootstrap to succeed, got: %s", probeRes.ErrorReason)
	}

	stateMu.RLock()
	registeredAgentPub := appCfg.Servers[0].AgentNoiseStaticPublicKey
	expectedAgentPub := appCfg.AgentNoiseStaticPublicKey
	stateMu.RUnlock()
	if registeredAgentPub == "" || registeredAgentPub != expectedAgentPub {
		t.Fatalf("expected AgentNoiseStaticPublicKey %q to be registered after bootstrap, got %q", expectedAgentPub, registeredAgentPub)
	}

	// 2. End-to-end TCP stream forwarding over Noise_IKpsk2
	entryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("entryLn listen failed: %v", err)
	}
	defer entryLn.Close()
	go acceptTrafficEntryLoop(entryLn, peer, tc, strconv.Itoa(targetPort))

	cli, err := net.DialTimeout("tcp", entryLn.Addr().String(), 4*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout entryLn failed: %v", err)
	}
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(8 * time.Second))

	payload := make([]byte, 48*1024)
	_, _ = io.ReadFull(rand.Reader, payload)
	go func() {
		_, _ = cli.Write(payload)
	}()

	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(cli, echoed); err != nil || !bytes.Equal(payload, echoed) {
		t.Fatalf("Noise_IKpsk2 TCP forwarding echo mismatch: err=%v", err)
	}
}

func TestPart2Message1AloneHasZeroSideEffects(t *testing.T) {
	peer, tc := setupNoiseStealthTestEnv(t)

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("targetLn failed: %v", err)
	}
	defer targetLn.Close()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	var targetDialed atomic.Bool
	go func() {
		for {
			c, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			targetDialed.Store(true)
			_ = c.Close()
		}
	}()

	tc.ListenPort = allocateFreeTCPPort(t)
	tc.Enabled = true
	tc.ForwardPorts = strconv.Itoa(targetPort)

	stateMu.Lock()
	appCfg.Servers[0].AgentNoiseStaticPublicKey = appCfg.AgentNoiseStaticPublicKey
	appCfg.Servers[0].Status = "WAITING"
	testSetTunnelByID(&appCfg.Servers[0], tc)
	peer = appCfg.Servers[0]
	cfgSnap := appCfg
	stateMu.Unlock()

	ln, err := startNoiseStealthServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startNoiseStealthServerListener failed: %v", err)
	}
	defer ln.Close()

	localStatic, localSignPriv, localSignPubHex, psk, err := loadLocalNoiseKeyMaterial(cfgSnap, peer)
	if err != nil {
		t.Fatalf("loadLocalNoiseKeyMaterial failed: %v", err)
	}
	remoteStatic, err := decodeHexExact(cfgSnap.AgentNoiseStaticPublicKey, 32)
	if err != nil {
		t.Fatalf("decodeHexExact failed: %v", err)
	}

	hs, err := newNoiseIKpsk2HandshakeState(noiseIKpsk2Config{
		Initiator:     true,
		Prologue:      []byte("SAHAND-NOISE-IKPSK2-V2|" + strings.ToLower(peer.ID)),
		StaticKeypair: localStatic,
		PeerStatic:    remoteStatic,
		PresharedKey:  psk[:],
	})
	if err != nil {
		t.Fatalf("newNoiseIKpsk2HandshakeState failed: %v", err)
	}

	nowUnix := time.Now().Unix()
	nonceHex, _ := randomHex(16)
	idTranscript := []byte("SAHAND-NOISE-ID-V2|" + strings.ToLower(cfgSnap.NodeID) + "|" + strings.ToLower(peer.ID) + "|" + hex.EncodeToString(localStatic.Public) + "|" + strconv.FormatInt(nowUnix, 10) + "|" + nonceHex)
	idSig := hex.EncodeToString(ed25519.Sign(localSignPriv, idTranscript))

	msg1Payload, _ := json.Marshal(noiseHandshakeMsg1Payload{
		TimestampUnix: nowUnix,
		ClientNonce:   nonceHex,
		SenderNodeID:  strings.ToLower(cfgSnap.NodeID),
		PeerID:        strings.ToLower(peer.ID),
		SigningPubKey: localSignPubHex,
		IdentitySig:   idSig,
	})
	msg1Wire, _, _, err := hs.WriteMessage(msg1Payload)
	if err != nil {
		t.Fatalf("WriteMessage failed: %v", err)
	}

	rawConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout failed: %v", err)
	}
	obfsKey, err := noiseHandshakeObfsKey(cfgSnap, peer)
	if err != nil {
		t.Fatalf("noiseHandshakeObfsKey failed: %v", err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeNoiseHandshakePacket(rawConn, obfsKey, true, noiseWireTypeHandshakeMsg1, msg1Wire); err != nil {
		t.Fatalf("writeNoiseHandshakePacket failed: %v", err)
	}

	// Read Message 2 from server and then immediately close rawConn without sending Message 3
	if typ, _, err := readNoiseHandshakePacket(rawConn, obfsKey, false); err != nil || typ != noiseWireTypeHandshakeMsg2 {
		t.Fatalf("expected obfuscated Message 2, got type=0x%02x err=%v", typ, err)
	}
	_ = rawConn.Close()

	time.Sleep(80 * time.Millisecond)

	if targetDialed.Load() {
		t.Fatalf("CRITICAL: Server dialed target destination port before Message 3 authentication completed!")
	}
	stateMu.RLock()
	srvStatus := appCfg.Servers[0].Status
	stateMu.RUnlock()
	if srvStatus == "CONNECTED" {
		t.Fatalf("CRITICAL: Server marked peer CONNECTED on Message 1 alone before Message 3 completed!")
	}
}

func TestPart2FrameParserAADAndTruncatedConnectionHandling(t *testing.T) {
	var k1, k2, m1, m2 [32]byte
	_, _ = io.ReadFull(rand.Reader, k1[:])
	_, _ = io.ReadFull(rand.Reader, k2[:])
	_, _ = io.ReadFull(rand.Reader, m1[:])
	_, _ = io.ReadFull(rand.Reader, m2[:])

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	clientTC := newNoiseTransportConn(c1, true, newNoiseCipherState(k1, m1), newNoiseCipherState(k2, m2), [32]byte{}, nil)
	serverTC := newNoiseTransportConn(c2, false, newNoiseCipherState(k1, m1), newNoiseCipherState(k2, m2), [32]byte{}, nil)

	// Oversized frame (> 32768 bytes) must be rejected by WriteFrame
	oversized := make([]byte, noiseMaxPlaintextLen+1)
	if err := clientTC.WriteFrame(noiseFrameTypeData, oversized); err == nil {
		t.Fatalf("expected WriteFrame to reject plaintext exceeding noiseMaxPlaintextLen")
	}

	// Tamper with the masked length prefix and with the sealed type byte on the
	// wire: both are covered by the AEAD (length as AAD, type inside the
	// plaintext) so ReadFrame must reject them.
	for _, tamperAt := range []int{0, 1, noiseFrameLenPrefixLen, noiseFrameLenPrefixLen + 5} {
		rawCli, rawSrv := net.Pipe()
		txState := newNoiseCipherState(k1, m1)
		rxState := newNoiseCipherState(k1, m1)
		srvWatcher := newNoiseTransportConn(rawSrv, false, rxState, newNoiseCipherState(k2, m2), [32]byte{}, nil)

		go func(pos int) {
			wire, _ := sealNoiseTransportRecord(txState, noiseFrameTypeData, []byte("authenticated-frame-payload"), 40)
			wire[pos] ^= 0x01
			_, _ = rawCli.Write(wire)
			// Keep feeding so a length-prefix tamper that inflates the
			// record still terminates (AEAD fails) instead of blocking.
			filler := make([]byte, noiseMaxCiphertextLen)
			_, _ = rawCli.Write(filler)
		}(tamperAt)

		if _, _, err := srvWatcher.ReadFrame(); err == nil {
			t.Fatalf("expected authentication failure when wire byte %d is modified", tamperAt)
		}
		_ = rawCli.Close()
		_ = rawSrv.Close()
	}

	// Truncated frame handling: close connection mid-ciphertext and verify ReadFrame returns an error cleanly
	truncCli, truncSrv := net.Pipe()
	txTrunc := newNoiseCipherState(k1, m1)
	rxTrunc := newNoiseCipherState(k1, m1)
	truncReader := newNoiseTransportConn(truncSrv, false, rxTrunc, newNoiseCipherState(k2, m2), [32]byte{}, nil)

	go func() {
		wire, _ := sealNoiseTransportRecord(txTrunc, noiseFrameTypeData, make([]byte, 512), 0)
		_, _ = truncCli.Write(wire[:100])
		_ = truncCli.Close()
	}()

	if _, _, err := truncReader.ReadFrame(); err == nil {
		t.Fatalf("expected truncated frame to fail with unexpected EOF")
	}
	_ = serverTC.Close()
}
