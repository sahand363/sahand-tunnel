package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// Tests for methods 21 (TCP Multiplex) and 22 (WebSocket Multiplex) on the
// shared smux v2 engine (mux_smux.go).

type muxMethodCase struct {
	id    int
	label string
	dial  muxDialFunc
	start func(ServerPeer, TunnelConfig) (net.Listener, error)
	fwd   func(net.Conn, ServerPeer, TunnelConfig, string)
	probe func(ServerPeer, TunnelConfig, string) MethodResult
	sync  func(ServerPeer, TunnelConfig, int64) bool
}

var muxMethodCases = []muxMethodCase{
	{21, tcpMuxLabel, dialTCPMuxCarrier, startTCPMultiplexServerListener, forwardTCPMultiplexTraffic, probeTCPMultiplex, pushTCPMultiplexParitySync},
	{22, wsMuxLabel, dialWSMuxCarrier, startWSMultiplexServerListener, forwardWSMultiplexTraffic, probeWSMultiplex, pushWSMultiplexParitySync},
}

func startMuxTestServer(t *testing.T, c muxMethodCase, peer ServerPeer, tc TunnelConfig) net.Listener {
	t.Helper()
	ln, err := c.start(peer, tc)
	if err != nil {
		t.Fatalf("method %d: start listener: %v", c.id, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		stopMuxPeerSessions(c.label, peer.ID)
	})
	return ln
}

func muxPooledSession(label string, peer ServerPeer, tc TunnelConfig) *smux.Session {
	muxPoolMu.Lock()
	e := muxPool[muxPoolKey(label, peer, tc)]
	muxPoolMu.Unlock()
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sess
}

func TestMuxProbeSyncAndEcho(t *testing.T) {
	for _, c := range muxMethodCases {
		t.Run(strconv.Itoa(c.id), func(t *testing.T) {
			peer, tc, echoPort := setupCarrierTestEnv(t, c.id)
			startMuxTestServer(t, c, peer, tc)

			if res := c.probe(peer, tc, "master-node-01"); !res.Success {
				t.Fatalf("probe failed: %s", res.ErrorReason)
			}
			if !c.sync(peer, tc, 7) {
				t.Fatalf("parity sync failed")
			}
			addr := startCarrierEntry(t, c.fwd, peer, tc, strconv.Itoa(echoPort))
			carrierEchoRoundTrip(t, addr, 300*1024)
			carrierEchoRoundTrip(t, addr, 1)

			// Probe, sync and both forwards shared one session.
			sess := muxPooledSession(c.label, peer, tc)
			if sess == nil || sess.IsClosed() {
				t.Fatalf("expected one live pooled session")
			}
		})
	}
}

// 8 parallel 256 KB streams on one session; stream 0's reader is paused until
// the other 7 have completed. With smux v1 (session-wide buffer only) the
// paused stream would eat the whole (deliberately small) session buffer and
// stall every stream; with v2 per-stream windows it may only hold its own
// window, so the others finish.
func TestMuxSlowStreamDoesNotStallOthers(t *testing.T) {
	origWin, origForced := muxStreamWindowBytes, muxSessionBufferForced
	muxStreamWindowBytes = 32 * 1024
	muxSessionBufferForced = 192 * 1024
	t.Cleanup(func() { muxStreamWindowBytes, muxSessionBufferForced = origWin, origForced })

	for _, c := range muxMethodCases {
		t.Run(strconv.Itoa(c.id), func(t *testing.T) {
			peer, tc, echoPort := setupCarrierTestEnv(t, c.id)
			startMuxTestServer(t, c, peer, tc)

			const nStreams = 8
			const size = 256 * 1024
			streams := make([]*smux.Stream, nStreams)
			for i := range streams {
				st, err := muxDialForwardStream(c.label, c.dial, peer, tc, strconv.Itoa(echoPort), 5*time.Second)
				if err != nil {
					t.Fatalf("open stream %d: %v", i, err)
				}
				streams[i] = st
				defer st.Close()
			}
			sess := muxPooledSession(c.label, peer, tc)
			if sess == nil || sess.NumStreams() != nStreams {
				t.Fatalf("expected %d streams on one shared session", nStreams)
			}

			payloads := make([][]byte, nStreams)
			for i := range payloads {
				payloads[i] = make([]byte, size)
				_, _ = rand.Read(payloads[i])
			}

			release := make(chan struct{})
			othersDone := make(chan struct{})
			errs := make(chan error, 2*nStreams)
			var others sync.WaitGroup
			others.Add(nStreams - 1)
			var all sync.WaitGroup
			all.Add(nStreams)

			for i := 0; i < nStreams; i++ {
				i := i
				st := streams[i]
				go func() {
					if _, err := st.Write(payloads[i]); err != nil {
						errs <- fmt.Errorf("stream %d write: %v", i, err)
						return
					}
					if err := st.CloseWrite(); err != nil {
						errs <- fmt.Errorf("stream %d closewrite: %v", i, err)
					}
				}()
				go func() {
					defer all.Done()
					if i != 0 {
						defer others.Done()
					} else {
						<-release // deliberately paused reader
					}
					got, err := io.ReadAll(st)
					if err != nil {
						errs <- fmt.Errorf("stream %d read: %v (%d bytes)", i, err, len(got))
						return
					}
					if !bytes.Equal(got, payloads[i]) {
						errs <- fmt.Errorf("stream %d: echo mismatch (%d/%d bytes)", i, len(got), size)
					}
				}()
			}

			go func() { others.Wait(); close(othersDone) }()
			select {
			case <-othersDone:
			case err := <-errs:
				close(release)
				t.Fatal(err)
			case <-time.After(25 * time.Second):
				close(release)
				t.Fatalf("other streams stalled behind the paused stream")
			}

			close(release)
			done := make(chan struct{})
			go func() { all.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(25 * time.Second):
				t.Fatalf("paused stream did not complete after resuming")
			}
			select {
			case err := <-errs:
				t.Fatal(err)
			default:
			}
		})
	}
}

// Half-close: the client's FIN reaches the target (which only answers after
// EOF) and the answer still flows back on the half-closed stream.
func TestMuxHalfClose(t *testing.T) {
	for _, c := range muxMethodCases {
		t.Run(strconv.Itoa(c.id), func(t *testing.T) {
			peer, tc, _ := setupCarrierTestEnv(t, c.id)

			tln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tln.Close()
			go func() {
				for {
					conn, err := tln.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						n, _ := io.Copy(io.Discard, conn) // until the tunnel's FIN
						_, _ = fmt.Fprintf(conn, "got:%d", n)
					}(conn)
				}
			}()
			targetPort := strconv.Itoa(tln.Addr().(*net.TCPAddr).Port)
			tc.ForwardPorts = targetPort
			startMuxTestServer(t, c, peer, tc)

			// Directly on a stream ...
			st, err := muxDialForwardStream(c.label, c.dial, peer, tc, targetPort, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = st.SetDeadline(time.Now().Add(15 * time.Second))
			payload := make([]byte, 100*1024)
			if _, err := st.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := st.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			resp, err := io.ReadAll(st)
			_ = st.Close()
			if err != nil || string(resp) != "got:102400" {
				t.Fatalf("half-close answer: %q %v", resp, err)
			}

			// ... and end to end through the entry port (TCP FIN in, FIN out).
			addr := startCarrierEntry(t, c.fwd, peer, tc, targetPort)
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			if _, err := conn.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			_ = conn.(*net.TCPConn).CloseWrite()
			resp, err = io.ReadAll(conn)
			if err != nil || string(resp) != "got:5" {
				t.Fatalf("entry half-close answer: %q %v", resp, err)
			}
		})
	}
}

func TestMuxForwardPortsRefused(t *testing.T) {
	for _, c := range muxMethodCases {
		t.Run(strconv.Itoa(c.id), func(t *testing.T) {
			peer, tc, echoPort := setupCarrierTestEnv(t, c.id)
			startMuxTestServer(t, c, peer, tc)

			disallowed := "22"
			if strconv.Itoa(echoPort) == disallowed {
				disallowed = "23"
			}
			if _, err := muxDialForwardStream(c.label, c.dial, peer, tc, disallowed, 5*time.Second); err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("expected forbidden for port outside ForwardPorts, got %v", err)
			}
			addr := startCarrierEntry(t, c.fwd, peer, tc, disallowed)
			carrierExpectRefused(t, addr)

			// The refusal did not kill the session: an allowed port still works.
			st, err := muxDialForwardStream(c.label, c.dial, peer, tc, strconv.Itoa(echoPort), 5*time.Second)
			if err != nil {
				t.Fatalf("allowed port after refusal: %v", err)
			}
			_ = st.Close()
		})
	}
}

func TestMuxTrafficToggleOffRefused(t *testing.T) {
	for _, c := range muxMethodCases {
		t.Run(strconv.Itoa(c.id), func(t *testing.T) {
			peer, tc, echoPort := setupCarrierTestEnv(t, c.id)
			tc.Enabled = false
			startMuxTestServer(t, c, peer, tc)
			if _, err := muxDialForwardStream(c.label, c.dial, peer, tc, strconv.Itoa(echoPort), 5*time.Second); err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("expected forbidden with traffic toggle off, got %v", err)
			}
			if res := c.probe(peer, tc, "master-node-01"); !res.Success {
				t.Fatalf("probe must still work with traffic off: %s", res.ErrorReason)
			}
		})
	}
}

// A dead pooled session (server restarted) is replaced transparently.
func TestMuxReconnectAfterDeadSession(t *testing.T) {
	for _, c := range muxMethodCases {
		t.Run(strconv.Itoa(c.id), func(t *testing.T) {
			peer, tc, echoPort := setupCarrierTestEnv(t, c.id)
			ln := startMuxTestServer(t, c, peer, tc)
			addr := startCarrierEntry(t, c.fwd, peer, tc, strconv.Itoa(echoPort))
			carrierEchoRoundTrip(t, addr, 4096)
			first := muxPooledSession(c.label, peer, tc)

			_ = ln.Close() // tears down the server sessions too
			deadline := time.Now().Add(5 * time.Second)
			for !first.IsClosed() && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if !first.IsClosed() {
				t.Fatalf("client session did not notice the server going away")
			}
			startMuxTestServer(t, c, peer, tc)
			carrierEchoRoundTrip(t, addr, 4096)
			if second := muxPooledSession(c.label, peer, tc); second == nil || second == first || second.IsClosed() {
				t.Fatalf("expected a fresh live session after reconnect")
			}
		})
	}
}

func TestTCPMuxHandshakeWrongTagRejected(t *testing.T) {
	c := muxMethodCases[0]
	peer, tc, _ := setupCarrierTestEnv(t, c.id)
	startMuxTestServer(t, c, peer, tc)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	nonce := make([]byte, tcpMuxChallengeLen)
	if _, err := io.ReadFull(conn, nonce); err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(make([]byte, tcpMuxTagLen))
	var b [1]byte
	if n, _ := conn.Read(b[:]); n != 0 {
		t.Fatalf("server answered %x to a wrong tag; expected silent close", b[:n])
	}
}
