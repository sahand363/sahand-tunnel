package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// Capture 50 real UDP_FALLBACK datagrams carrying fresh handshake packets
// (exactly what goes on the wire) and check that no bit in the first 64
// bytes is constant and that the datagram length varies.
func TestSahandRawV3HandshakeHasNoFixedBytesOrSize(t *testing.T) {
	authKey := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, authKey)

	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer sink.Close()
	backend, err := newUDPFallbackBackend("127.0.0.1", 0, "")
	if err != nil {
		t.Fatalf("newUDPFallbackBackend failed: %v", err)
	}
	defer backend.Close()

	const rounds = 50
	var inits, resps [][]byte
	buf := make([]byte, 2048)
	for i := 0; i < rounds; i++ {
		priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		w, err := buildRawHandshakePacket(rawPktHandshakeInit, 0xA1B2C3D4, priv.PublicKey().Bytes(), authKey)
		if err != nil {
			t.Fatalf("buildRawHandshakePacket failed: %v", err)
		}
		if err := backend.SendPacket(sink.LocalAddr().(*net.UDPAddr), 12345, 0, rawTCPFlagSYN, w); err != nil {
			t.Fatalf("SendPacket failed: %v", err)
		}
		_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP failed: %v", err)
		}
		inits = append(inits, append([]byte(nil), buf[:n]...))

		r, err := buildRawHandshakePacket(rawPktHandshakeResp, 0xA1B2C3D4, priv.PublicKey().Bytes(), authKey)
		if err != nil {
			t.Fatalf("buildRawHandshakePacket resp failed: %v", err)
		}
		resps = append(resps, r)
	}
	assertNoConstantBits(t, "SAHAND-RAW handshake init datagram", inits, 64)
	assertLengthsVary(t, "SAHAND-RAW handshake init datagram", inits)
	assertNoConstantBits(t, "SAHAND-RAW handshake resp", resps, 64)
	assertLengthsVary(t, "SAHAND-RAW handshake resp", resps)

	// Data envelopes: identical type/epoch/seq (first packet of 50 fresh
	// sessions sharing one session ID) must still show no constant header bit.
	var envs [][]byte
	for i := 0; i < rounds; i++ {
		secret := make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, secret)
		box := newRawSecurityBox(0x01020304, secret, authKey, true)
		env, seq, err := box.SealEnvelope(rawPktData, []byte("identical-plaintext"))
		if err != nil || seq != 1 {
			t.Fatalf("SealEnvelope failed: %v (seq %d)", err, seq)
		}
		envs = append(envs, env)
	}
	assertNoConstantBits(t, "SAHAND-RAW data envelope", envs, rawEnvelopeMinLen)
}

func TestSahandRawV3TamperWrongKeyAndReplayDetected(t *testing.T) {
	authKey := make([]byte, 32)
	otherKey := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, authKey)
	_, _ = io.ReadFull(rand.Reader, otherKey)
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := priv.PublicKey().Bytes()

	hs, err := buildRawHandshakePacketPadded(rawPktHandshakeInit, 0xDEADBEEF, pub, authKey, 33)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	typ, sid, gotPub, err := parseAndVerifyRawHandshakePacket(hs, authKey)
	if err != nil || typ != rawPktHandshakeInit || sid != 0xDEADBEEF || !bytes.Equal(gotPub, pub) {
		t.Fatalf("handshake roundtrip failed: %v", err)
	}
	for pos := 0; pos < len(hs); pos++ {
		bad := append([]byte(nil), hs...)
		bad[pos] ^= 0x10
		if _, _, _, err := parseAndVerifyRawHandshakePacket(bad, authKey); err == nil {
			t.Fatalf("tampered handshake byte %d accepted", pos)
		}
	}
	if _, _, _, err := parseAndVerifyRawHandshakePacket(hs[:len(hs)-1], authKey); err == nil {
		t.Fatalf("truncated handshake accepted")
	}
	if _, _, _, err := parseAndVerifyRawHandshakePacket(append(append([]byte(nil), hs...), 0x00), authKey); err == nil {
		t.Fatalf("extended handshake accepted")
	}
	if _, _, _, err := parseAndVerifyRawHandshakePacket(hs, otherKey); err == nil {
		t.Fatalf("handshake accepted under the wrong peer key")
	}

	secret := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, secret)
	cli := newRawSecurityBox(7, secret, authKey, true)
	srv := newRawSecurityBox(7, secret, authKey, false)
	env, _, _ := cli.SealEnvelope(rawPktData, []byte("hello-v3"))
	for pos := 0; pos < len(env); pos++ {
		bad := append([]byte(nil), env...)
		bad[pos] ^= 0x01
		if _, _, _, err := srv.OpenEnvelope(bad); err == nil {
			t.Fatalf("tampered envelope byte %d accepted", pos)
		}
	}
	// A box with the right session key but another peer's HP key cannot
	// even recover the header.
	wrongHP := newRawSecurityBox(7, secret, otherKey, false)
	if _, _, _, err := wrongHP.OpenEnvelope(env); err == nil {
		t.Fatalf("envelope accepted with the wrong header-protection key")
	}
	if sidPeek, ok := rawPeekSessionID(&srv.hpKey, env); !ok || sidPeek != 7 {
		t.Fatalf("server demux could not unmask session ID: %d %v", sidPeek, ok)
	}
	pt, plain, _, err := srv.OpenEnvelope(env)
	if err != nil || pt != rawPktData || string(plain) != "hello-v3" {
		t.Fatalf("untampered envelope failed: %v", err)
	}
	if _, _, _, err := srv.OpenEnvelope(env); err == nil {
		t.Fatalf("replayed envelope accepted")
	}
}

// 256KB echo through a real UDP_FALLBACK session (handshake, padded leading
// frames, header-protected envelopes, server demux).
func TestSahandRawV3Roundtrip256KB(t *testing.T) {
	peer, tc := setupSahandRawTestEnv(t)
	target, closeTarget := startLocalTCPEchoTarget(t)
	defer closeTarget()

	tc.ListenPort = allocateFreeUDPPort(t)
	tc.RawTransport = RawTransportModeUDP
	tc.Enabled = true
	tc.ForwardPorts = strconv.Itoa(target)

	pConn, err := startSahandRawServer(peer, tc)
	if err != nil {
		t.Fatalf("startSahandRawServer failed: %v", err)
	}
	defer func() {
		stopSahandRawPeerResources(peer.ID)
		_ = pConn.Close()
	}()

	sess, err := getOrDialSahandRawSession(peer, tc, 4*time.Second)
	if err != nil {
		t.Fatalf("getOrDialSahandRawSession failed: %v", err)
	}
	st, err := sess.OpenStream(uint16(target), 3*time.Second)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 256*1024)
	_, _ = io.ReadFull(rand.Reader, payload)
	go func() { _, _ = st.Write(payload) }()

	echo := make([]byte, len(payload))
	done := make(chan error, 1)
	go func() {
		_, rErr := io.ReadFull(st, echo)
		done <- rErr
	}()
	select {
	case rErr := <-done:
		if rErr != nil {
			t.Fatalf("256KB echo read failed: %v", rErr)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("256KB echo timed out")
	}
	if !bytes.Equal(payload, echo) {
		t.Fatalf("256KB echo mismatch")
	}
}
