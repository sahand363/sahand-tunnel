//go:build realnet

package main

// Real-network driver for methods 31-33 (not part of the normal suite).
// RN_ROLE=server: start the method's server listener on RN_PORT plus local
//   targets (source 28199, sink 28197, echo 28198 on 127.0.0.1); write the
//   shared pairing state to RN_STATE if absent; run until RN_STOPFILE exists.
// RN_ROLE=client: load RN_STATE, point peer.IP at RN_SERVER, probe, ping,
//   download and upload RN_SIZE bytes through the tunnel with SHA-256 checks.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type rnState struct {
	Cfg  Config     `json:"cfg"`
	Peer ServerPeer `json:"peer"`
}

func rnEnvInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

// deterministic payload so both ends can compute the expected SHA-256
func rnStream(seed uint64) io.Reader {
	return mrand.NewChaCha8([32]byte{byte(seed), 0x5a, 0x17})
}

func rnExpected(size int, seed uint64) string {
	h := sha256.New()
	io.CopyN(h, rnStream(seed), int64(size))
	return hex.EncodeToString(h.Sum(nil))
}

func rnTunnel(peer ServerPeer, id int) TunnelConfig {
	for _, c := range peer.Tunnels {
		if c.ID == id {
			return c
		}
	}
	panic("no tunnel")
}

func TestRealNet(t *testing.T) {
	role := os.Getenv("RN_ROLE")
	id := rnEnvInt("RN_METHOD", 31)
	port := rnEnvInt("RN_PORT", 28000+id)
	size := rnEnvInt("RN_SIZE", 50*1024*1024)
	statePath := os.Getenv("RN_STATE")
	if role == "" || statePath == "" {
		t.Skip("RN_ROLE / RN_STATE not set")
	}
	if d := os.Getenv("RN_CFGDIR"); d != "" {
		_ = os.MkdirAll(d, 0700)
		t.Setenv("SAHAND_CONFIG", d+"/config.json")
	}
	var st rnState
	if b, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatal(err)
		}
	} else {
		peer, _ := setupWSSTestEnv(t)
		stateMu.RLock()
		st = rnState{Cfg: appCfg, Peer: peer}
		stateMu.RUnlock()
		b, _ := json.Marshal(st)
		if err := os.WriteFile(statePath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	stateMu.Lock()
	appCfg = st.Cfg
	stateMu.Unlock()
	peer := st.Peer
	tc := rnTunnel(peer, id)
	tc.Enabled = true
	tc.ListenPort = port
	tc.ForwardPorts = "28197,28198,28199"
	tc.SpeedLimitMBps = ""
	if v := os.Getenv("RN_KCPFEC"); v != "" {
		tc.KCPFEC = v
	}
	if v := os.Getenv("RN_COVERS"); v != "" {
		tc.ChameleonCovers = v
	}
	if v := os.Getenv("RN_PCKFLAGS"); v != "" {
		tc.PCKFlags = v
	}

	if lp := rnEnvInt("RN_LOSS", 0); lp > 0 { // permille, both directions of this process
		var dropped atomic.Uint64
		kcpfecPacketConnHook = func(pc net.PacketConn, _ bool) net.PacketConn {
			return &lossyPacketConn{PacketConn: pc, lossPermille: lp, dropped: &dropped}
		}
		defer func() { t.Logf("RN_LOSS dropped %d datagrams", dropped.Load()) }()
	}
	if role == "server" {
		peer.IP = os.Getenv("RN_PEERIP") // allowed client source (empty = any)
		rnTargets(t, size)
		var ln net.Listener
		var err error
		switch id {
		case 31:
			ln, err = startKCPFECServerListener(peer, tc)
		case 32:
			ln, err = startChameleonServerListener(peer, tc)
		case 33:
			ln, err = pckCarrier.startServer(peer, tc)
		}
		if err != nil {
			t.Fatalf("server start: %v", err)
		}
		t.Logf("method %d server listening on %d (fec=%q covers=%q flags=%q)", id, port, tc.KCPFEC, tc.ChameleonCovers, tc.PCKFlags)
		stop := os.Getenv("RN_STOPFILE")
		for {
			if _, err := os.Stat(stop); err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		_ = ln.Close()
		switch id {
		case 31:
			stopKCPFECPeerResources(peer.ID)
		case 32:
			stopChameleonPeerResources(peer.ID)
		case 33:
			stopPCKPeerResources(peer.ID)
		}
		time.Sleep(500 * time.Millisecond)
		t.Logf("server stopped")
		return
	}

	// ---- client ----
	peer.IP = os.Getenv("RN_SERVER")
	var fwd func(net.Conn, ServerPeer, TunnelConfig, string)
	var probe func(ServerPeer, TunnelConfig, string) MethodResult
	switch id {
	case 31:
		fwd, probe = forwardKCPFECTraffic, probeKCPFEC
	case 32:
		fwd, probe = forwardChameleonTraffic, probeChameleon
	case 33:
		fwd, probe = forwardPCKTraffic, probePCK
	}
	t0 := time.Now()
	res := probe(peer, tc, "")
	t.Logf("PROBE success=%v latency=%dms min=%d max=%d jitter=%d loss=%d%% err=%q (took %v)", res.Success, res.LatencyMS, res.MinLatencyMS, res.MaxLatencyMS, res.JitterMS, res.PacketLossPct, res.ErrorReason, time.Since(t0))
	if !res.Success {
		t.Fatalf("probe failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targetOf := map[string]string{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// first byte selects the target: 'D' source, 'U' sink, 'E' echo
			go func(c net.Conn) {
				b := make([]byte, 1)
				if _, err := io.ReadFull(c, b); err != nil {
					c.Close()
					return
				}
				tp := map[byte]string{'D': "28199", 'U': "28197", 'E': "28198"}[b[0]]
				_ = targetOf
				fwd(c, peer, tc, tp)
			}(c)
		}
	}()
	entry := ln.Addr().String()
	dial := func(kind byte) net.Conn {
		c, err := net.DialTimeout("tcp", entry, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte{kind})
		return c
	}

	// latency: 30 small echoes over one stream
	{
		c := dial('E')
		c.SetDeadline(time.Now().Add(60 * time.Second))
		buf := make([]byte, 64)
		var rtts []float64
		for i := 0; i < 31; i++ {
			s := time.Now()
			if _, err := c.Write(buf); err != nil {
				t.Fatalf("echo write: %v", err)
			}
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Fatalf("echo read: %v", err)
			}
			if i > 0 {
				rtts = append(rtts, float64(time.Since(s).Microseconds())/1000)
			}
		}
		c.Close()
		sort.Float64s(rtts)
		sum := 0.0
		for _, r := range rtts {
			sum += r
		}
		t.Logf("RTT over tunnel (64B echo x30): min=%.1fms p50=%.1fms avg=%.1fms max=%.1fms", rtts[0], rtts[len(rtts)/2], sum/float64(len(rtts)), rtts[len(rtts)-1])
	}
	// first-stream setup time
	{
		s := time.Now()
		c := dial('E')
		c.Write([]byte("x"))
		b := make([]byte, 1)
		c.SetDeadline(time.Now().Add(20 * time.Second))
		io.ReadFull(c, b)
		c.Close()
		t.Logf("new stream open+1B echo: %v", time.Since(s))
	}
	want := rnExpected(size, 1)
	// download
	{
		c := dial('D')
		c.SetDeadline(time.Now().Add(15 * time.Minute))
		h := sha256.New()
		s := time.Now()
		n, err := io.Copy(h, c)
		el := time.Since(s)
		c.Close()
		got := hex.EncodeToString(h.Sum(nil))
		t.Logf("DOWNLOAD %d bytes in %v = %.2f MB/s (%.1f Mbit/s) err=%v sha_match=%v", n, el.Round(time.Millisecond), float64(n)/1e6/el.Seconds(), float64(n)*8/1e6/el.Seconds(), err, got == want && n == int64(size))
		if got != want || n != int64(size) {
			t.Errorf("download SHA mismatch: got %s want %s (n=%d)", got, want, n)
		}
	}
	// upload
	{
		c := dial('U')
		c.SetDeadline(time.Now().Add(15 * time.Minute))
		s := time.Now()
		n, err := io.CopyN(c, rnStream(1), int64(size))
		if cw, ok := c.(*net.TCPConn); ok {
			cw.CloseWrite()
		}
		line, rerr := bufio.NewReader(c).ReadString('\n')
		el := time.Since(s)
		c.Close()
		got := strings.TrimSpace(line)
		t.Logf("UPLOAD %d bytes in %v = %.2f MB/s (%.1f Mbit/s) err=%v/%v sha_match=%v", n, el.Round(time.Millisecond), float64(n)/1e6/el.Seconds(), float64(n)*8/1e6/el.Seconds(), err, rerr, got == want)
		if got != want {
			t.Errorf("upload SHA mismatch: server got %q want %s", got, want)
		}
	}
	fmt.Println("CLIENT DONE")
}

func rnTargets(t *testing.T, size int) {
	listen := func(p string, h func(net.Conn)) {
		ln, err := net.Listen("tcp", "127.0.0.1:"+p)
		if err != nil {
			t.Fatalf("target %s: %v", p, err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); h(c) }()
			}
		}()
	}
	listen("28199", func(c net.Conn) { io.CopyN(c, rnStream(1), int64(size)) })
	listen("28198", func(c net.Conn) { io.Copy(c, c) })
	listen("28197", func(c net.Conn) {
		h := sha256.New()
		n, _ := io.Copy(h, c)
		fmt.Fprintf(c, "%s\n", hex.EncodeToString(h.Sum(nil)))
		t.Logf("sink received %d bytes", n)
	})
}
