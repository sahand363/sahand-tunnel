package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"
)

type syncStreamRW struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (s *syncStreamRW) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *syncStreamRW) Write(p []byte) (int, error) { return s.out.Write(p) }

func syncStreamRequest(t *testing.T, pkt SyncPacket) *syncStreamRW {
	t.Helper()
	raw, err := json.Marshal(pkt)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(raw)))
	copy(buf[4:], raw)
	return &syncStreamRW{in: bytes.NewReader(buf)}
}

// The length-prefixed parity sync used by methods 10, 24, 25 and 26 must only
// accept a payload that names the peer the carrier authenticated, exactly like
// carrierHandleSync: a forged PeerID (or a missing SenderID) is refused and
// nothing is written back.
func TestCarrierSyncStreamRequiresAuthenticatedPeerID(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	base := SyncPacket{
		Type:     "parity_sync",
		SenderID: "agent-node-x",
		PeerID:   peer.ID,
		MethodID: 10,
	}

	forged := base
	forged.PeerID = "some-other-peer"
	rw := syncStreamRequest(t, forged)
	if err := handleWebTransportParitySyncStream(rw, peer, "127.0.0.1"); err == nil {
		t.Fatal("forged PeerID accepted")
	}
	if rw.out.Len() != 0 {
		t.Fatalf("forged PeerID got a response (%d bytes)", rw.out.Len())
	}

	empty := base
	empty.PeerID = ""
	rw = syncStreamRequest(t, empty)
	if err := handleWebTransportParitySyncStream(rw, peer, "127.0.0.1"); err == nil || rw.out.Len() != 0 {
		t.Fatal("sync without PeerID accepted")
	}

	noSender := base
	noSender.SenderID = ""
	rw = syncStreamRequest(t, noSender)
	if err := handleWebTransportParitySyncStream(rw, peer, "127.0.0.1"); err == nil || rw.out.Len() != 0 {
		t.Fatal("sync without SenderID accepted")
	}

	rw = syncStreamRequest(t, base)
	if err := handleWebTransportParitySyncStream(rw, peer, "127.0.0.1"); err != nil {
		t.Fatalf("valid sync refused: %v", err)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(&rw.out, lenBuf[:]); err != nil {
		t.Fatalf("no response length: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
	if _, err := io.ReadFull(&rw.out, body); err != nil {
		t.Fatalf("short response: %v", err)
	}
	var resp SyncResponse
	if err := json.Unmarshal(body, &resp); err != nil || !resp.OK {
		t.Fatalf("bad response %q: %v", body, err)
	}
}
