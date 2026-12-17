package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// assertNoConstantBits fails when any bit in the first n bytes of the samples
// holds the same value in every sample (a constant byte is a special case).
// With 50 uniformly random samples a false failure has probability ~2^-40.
func assertNoConstantBits(t *testing.T, what string, samples [][]byte, n int) {
	t.Helper()
	for pos := 0; pos < n; pos++ {
		var seenOne, seenZero byte
		for _, s := range samples {
			if len(s) <= pos {
				t.Fatalf("%s: sample shorter than %d bytes", what, n)
			}
			seenOne |= s[pos]
			seenZero |= ^s[pos]
		}
		if seenOne != 0xFF || seenZero != 0xFF {
			t.Fatalf("%s: byte %d has a constant bit across %d samples (ones=%08b zeros=%08b)",
				what, pos, len(samples), seenOne, seenZero)
		}
	}
}

func assertLengthsVary(t *testing.T, what string, samples [][]byte) {
	t.Helper()
	seen := map[int]bool{}
	for _, s := range samples {
		seen[len(s)] = true
	}
	if len(seen) < len(samples)/4 {
		t.Fatalf("%s: only %d distinct lengths across %d samples", what, len(seen), len(samples))
	}
}

// Capture the real first flight (bootstrap-free Message 1) emitted by
// dialNoiseStealthSession 50 times and check it has no fixed bytes, bits,
// or size.
func TestPart4NoiseWireV3HandshakeHasNoFixedBytesOrSize(t *testing.T) {
	peer, tc := setupNoiseStealthTestEnv(t)

	stateMu.Lock()
	appCfg.Servers[0].AgentNoiseStaticPublicKey = appCfg.AgentNoiseStaticPublicKey
	peer = appCfg.Servers[0]
	cfgSnap := appCfg
	stateMu.Unlock()

	obfsKey, err := noiseHandshakeObfsKey(cfgSnap, peer)
	if err != nil {
		t.Fatalf("noiseHandshakeObfsKey failed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	tc.ListenPort = ln.Addr().(*net.TCPAddr).Port

	const rounds = 50
	captured := make(chan []byte, rounds)
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var buf bytes.Buffer
				typ, _, rErr := readNoiseHandshakePacket(io.TeeReader(c, &buf), obfsKey, true)
				if rErr != nil || typ != noiseWireTypeHandshakeMsg1 {
					captured <- nil
					return
				}
				captured <- buf.Bytes()
			}(c)
		}
	}()

	var msg1s [][]byte
	for i := 0; i < rounds; i++ {
		// The fake server closes after capturing, so the dial itself fails.
		_, _ = dialNoiseStealthSession(peer, tc, noiseAppCmdProbe, uint16(tc.ListenPort), 2*time.Second)
		select {
		case b := <-captured:
			if b == nil {
				t.Fatalf("round %d: captured first flight did not decode as an obfuscated Message 1", i)
			}
			msg1s = append(msg1s, b)
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: no first flight captured", i)
		}
	}
	assertNoConstantBits(t, "Message 1 first flight", msg1s, 64)
	assertLengthsVary(t, "Message 1 first flight", msg1s)

	// Message 2 / bootstrap response direction: seal realistic bodies.
	var msg2s [][]byte
	for i := 0; i < rounds; i++ {
		body, _ := json.Marshal(noiseHandshakeMsg2Payload{ServerUnix: time.Now().Unix(), ClientNonce: strings.Repeat("a", 32)})
		body = append(make([]byte, 32), body...) // ephemeral + sealed payload shape
		w, err := sealNoiseHandshakePacket(obfsKey, false, noiseWireTypeHandshakeMsg2, body,
			noiseRandomPadLen(noiseHandshakePadMin, noiseHandshakePadMax))
		if err != nil {
			t.Fatalf("sealNoiseHandshakePacket failed: %v", err)
		}
		msg2s = append(msg2s, w)
	}
	assertNoConstantBits(t, "Message 2", msg2s, 64)
	assertLengthsVary(t, "Message 2", msg2s)

	// Leading transport records (Message 3 and the first data records) are
	// padded, so their sizes differ between sessions.
	var firstRecords [][]byte
	for i := 0; i < rounds; i++ {
		var k, m [32]byte
		_, _ = io.ReadFull(rand.Reader, k[:])
		_, _ = io.ReadFull(rand.Reader, m[:])
		var sink bytes.Buffer
		ntc := &noiseTransportConn{raw: &fakeNoiseRawConn{w: &sink}}
		ntc.csTx.Store(newNoiseCipherState(k, m))
		if err := ntc.WriteFrame(noiseFrameTypeData, encodeNoiseMessage3Header(noiseAppCmdTCPForward, 443, "")); err != nil {
			t.Fatalf("WriteFrame failed: %v", err)
		}
		firstRecords = append(firstRecords, append([]byte(nil), sink.Bytes()...))
	}
	assertLengthsVary(t, "first transport record", firstRecords)
	assertNoConstantBits(t, "first transport record", firstRecords, 2+16)
}

func TestPart4NoiseWireV3TamperReflectionAndWrongKeyDetected(t *testing.T) {
	key := make([]byte, 32)
	otherKey := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, key)
	_, _ = io.ReadFull(rand.Reader, otherKey)
	body := []byte("noise-msg1-body-0123456789-abcdefghijklmnopqrstuvwxyz")

	wire, err := sealNoiseHandshakePacket(key, true, noiseWireTypeHandshakeMsg1, body, 77)
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	typ, got, err := readNoiseHandshakePacket(bytes.NewReader(wire), key, true)
	if err != nil || typ != noiseWireTypeHandshakeMsg1 || !bytes.Equal(got, body) {
		t.Fatalf("roundtrip failed: type=0x%02x err=%v", typ, err)
	}

	// Every single-bit flip anywhere in the packet (salt, masked length,
	// ciphertext, padding, tag) must be rejected.
	for pos := 0; pos < len(wire); pos++ {
		bad := append([]byte(nil), wire...)
		bad[pos] ^= 0x04
		stream := append(bad, make([]byte, noiseMaxHandshakeSealed)...) // never block on an inflated length
		if _, _, err := readNoiseHandshakePacket(bytes.NewReader(stream), key, true); err == nil {
			t.Fatalf("tampered handshake byte %d was accepted", pos)
		}
	}
	// Reflection (wrong direction) and wrong per-peer key must fail.
	if _, _, err := readNoiseHandshakePacket(bytes.NewReader(wire), key, false); err == nil {
		t.Fatalf("reflected handshake packet was accepted")
	}
	if _, _, err := readNoiseHandshakePacket(bytes.NewReader(append(append([]byte(nil), wire...), make([]byte, noiseMaxHandshakeSealed)...)), otherKey, true); err == nil {
		t.Fatalf("handshake packet accepted under the wrong key")
	}

	// Transport records: tamper the masked length, sealed type and padding.
	var k, m [32]byte
	_, _ = io.ReadFull(rand.Reader, k[:])
	_, _ = io.ReadFull(rand.Reader, m[:])
	rec, err := sealNoiseTransportRecord(newNoiseCipherState(k, m), noiseFrameTypeData, []byte("payload"), 100)
	if err != nil {
		t.Fatalf("sealNoiseTransportRecord failed: %v", err)
	}
	for pos := 0; pos < len(rec); pos++ {
		bad := append([]byte(nil), rec...)
		bad[pos] ^= 0x80
		stream := append(bad, make([]byte, noiseMaxCiphertextLen)...)
		if _, _, err := readNoiseTransportRecord(bytes.NewReader(stream), newNoiseCipherState(k, m)); err == nil {
			t.Fatalf("tampered transport record byte %d was accepted", pos)
		}
	}
	typ, data, err := readNoiseTransportRecord(bytes.NewReader(rec), newNoiseCipherState(k, m))
	if err != nil || typ != noiseFrameTypeData || string(data) != "payload" {
		t.Fatalf("untampered padded record failed: %v", err)
	}
}

func TestPart4NoiseWireV3Roundtrip256KBWithRekeyAndRecordReplayRejected(t *testing.T) {
	clientTC, serverTC, cleanup := createNoiseConnectedPair(t)
	defer cleanup()
	clientTC.SetAutoRekeyInterval(5)

	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := serverTC.Read(buf)
			if err != nil {
				return
			}
			if _, err := serverTC.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	payload := make([]byte, 256*1024)
	_, _ = io.ReadFull(rand.Reader, payload)
	writeErr := make(chan error, 1)
	go func() {
		// Small writes so many records (and several auto-rekeys) happen.
		var err error
		for off := 0; off < len(payload) && err == nil; off += 3000 {
			end := off + 3000
			if end > len(payload) {
				end = len(payload)
			}
			_, err = clientTC.Write(payload[off:end])
		}
		writeErr <- err
	}()
	_ = clientTC.raw.SetReadDeadline(time.Now().Add(15 * time.Second))
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(clientTC, echo); err != nil {
		t.Fatalf("256KB echo read failed: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("256KB write failed: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("256KB echo mismatch")
	}
	if clientTC.CurrentEpoch() < 1 {
		t.Fatalf("expected auto-rekey to advance epoch, got %d", clientTC.CurrentEpoch())
	}

	// Record replay: a byte-identical record re-injected must fail because
	// the receive nonce (and therefore the length mask) has moved on.
	var k, m [32]byte
	_, _ = io.ReadFull(rand.Reader, k[:])
	_, _ = io.ReadFull(rand.Reader, m[:])
	tx := newNoiseCipherState(k, m)
	rx := newNoiseCipherState(k, m)
	rec, _ := sealNoiseTransportRecord(tx, noiseFrameTypeData, []byte("once"), 10)
	if _, d, err := readNoiseTransportRecord(bytes.NewReader(rec), rx); err != nil || string(d) != "once" {
		t.Fatalf("first delivery failed: %v", err)
	}
	stream := append(append([]byte(nil), rec...), make([]byte, noiseMaxCiphertextLen)...)
	if _, _, err := readNoiseTransportRecord(bytes.NewReader(stream), rx); err == nil {
		t.Fatalf("replayed transport record was accepted")
	}
}

// An unauthenticated prober (random bytes) gets no reply and no early close.
func TestPart4NoiseServerSilentOnActiveProbe(t *testing.T) {
	peer, tc := setupNoiseStealthTestEnv(t)
	tc.ListenPort = allocateFreeTCPPort(t)
	tc.Enabled = true
	stateMu.Lock()
	testSetTunnelByID(&appCfg.Servers[0], tc)
	peer = appCfg.Servers[0]
	stateMu.Unlock()

	ln, err := startNoiseStealthServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startNoiseStealthServerListener failed: %v", err)
	}
	defer ln.Close()

	for _, n := range []int{1, 17, 64, 700} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 2*time.Second)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		junk := make([]byte, n)
		_, _ = io.ReadFull(rand.Reader, junk)
		_, _ = c.Write(junk)
		_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		var one [1]byte
		_, rErr := c.Read(one[:])
		var ne net.Error
		if !errors.As(rErr, &ne) || !ne.Timeout() {
			t.Fatalf("probe of %d random bytes: expected silent server (read timeout), got %v", n, rErr)
		}
		_ = c.Close()
	}
}

type fakeNoiseRawConn struct {
	net.Conn
	w io.Writer
}

func (f *fakeNoiseRawConn) Write(p []byte) (int, error) { return f.w.Write(p) }
func (f *fakeNoiseRawConn) Close() error                { return nil }
