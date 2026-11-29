// beamdrop CLI — pion/webrtc-based file transfer.
//
// Implements beamdrop's v3 protocol (browser-compatible) plus optional
// resume + SHA-256 verification extensions:
//
//   - Reuses beamdrop signaling: POST /api/rooms, WS /ws/{room},
//     pcIdx-tagged offer/answer/ice messages.
//   - 4 RTCPeerConnections; each carries one unordered/maxRetransmits:0 data DC
//     (label "file-N", N=0..3). pc[0] also carries one reliable+ordered control
//     DC (label "control") for meta / done / bitmap / complete JSON messages.
//   - AES-256-GCM per chunk. IV = [0,0,0,0] || BE64(seq). Key shared in the
//     URL fragment (#k=base64url) so it never reaches the signaling server.
//   - Wire format for chunks: [4-byte BE seq][AES-GCM ciphertext+tag].
//   - 16 KB plaintext chunks (matches browser SCTP fragment expectations).
//   - Receiver reports a bitmap on control every 200 ms; sender retransmits
//     missing seqs in passes (round-robin across DCs) until receiver sends
//     {"type":"complete"} or the pass limit is hit.
//
// Optional extensions (CLI implements; browser implements where feasible):
//   - meta.prefixHash: SHA-256 hex of the first 4096 bytes of the source file.
//     Receivers that find a matching .part file can resume safely.
//   - "resume" (recv→send): one-shot control message after meta carrying the
//     receiver's initial bitmap (chunks it already has on disk). The sender
//     skips those seqs in Phase 1 so resume only retransmits missing chunks.
//   - done.fileHash: SHA-256 hex of the entire plaintext file. The receiver
//     verifies after all chunks reassemble. AES-GCM already authenticates
//     each chunk individually, so this is belt-and-braces; senders MAY omit
//     it (browser sender currently does, since Web Crypto has no streaming
//     SHA-256 API).
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/bits"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mdp/qrterminal/v3"
	"github.com/pion/webrtc/v4"
)

// Version is set via -ldflags "-X main.Version=v0.2.0" at build time;
// the const fallback keeps `beamdrop --version` honest when run from `go run`.
var Version = "v0.9.3"

const (
	chunkSize              = 16 * 1024
	bufferedHigh           = 4 * 1024 * 1024
	bufferedLow            = 1 * 1024 * 1024
	numPCs                 = 4
	extraReliablePCs       = 4 // added for browser receivers in reliable mode
	seqHeaderBytes         = 4
	ivLength               = 12
	prefixHashSize         = 4096
	probeSeqBase           = 0xFFF00000 // data frames with seq >= this are bandwidth-probe dummies
	bitmapInterval         = 200 * time.Millisecond
	retransmitInterval     = 250 * time.Millisecond
	maxRetransmitInterval  = 8 * time.Second // back off up to this when receiver isn't keeping up
	maxRetransmitPasses    = 60
	retransmitBatchLimit   = 2000 // chunks per pass — keep small so receiver can drain between passes
	retransmitBatchMin     = 200  // floor when we shrink the batch under loss
	retransmitGraceMS      = 1200 // paced resends: don't re-send a chunk sent less than this ago
	retransmitReliableTail = 300  // this few chunks left: finish on the reliable channel
	stagnantPassThreshold  = 12   // ~3s of "no progress" passes before bailing
	relayInflightWindow    = 1000 // chunks (16MB) — relay-only cap, since pion bufferedAmount under-reports on TCP/TLS

	// Phase E/F: sender-side bandwidth probe + congestion control (datagram
	// path only — reliable/relay DCs already have SCTP's own CC).
	probeDurationMS  = 1200
	probeMinFileSize = 12 * 1024 * 1024
	probeResultWait  = 10 * time.Second // CPU-bound receivers answer late (event-queue backlog)
	probeRateFactor  = 0.8
	ccTickInterval   = 500 * time.Millisecond
	ccLossWindowNear = 1000 // ms — a chunk is judged delivered-or-lost this long after its send
	quietTicksReset  = 12   // bitmap silent this many ticks (6 s): re-measure the path afterwards
	ccSettleMS       = 300  // ms — sends this soon after a rate change still reflect the old rate
	ccMinSample      = 20
	ccMinRate        = 256 * 1024.0
	ccMaxRate        = 500 * 1024 * 1024.0
	// Slow start: the probe measures the NETWORK (probe frames skip
	// decrypt/store), but a phone receiver's CPU may absorb far less. Start
	// low and grow fast while clean — overshooting at t=0 builds a receive
	// backlog that poisons the whole transfer.
	ccInitialCap      = 8 * 1024 * 1024.0
	ccSlowStartGrowth = 1.6

	resumeWaitTimeout = 1500 * time.Millisecond
	protocolVersion   = 3
	defaultServer     = "https://p2p.draft-publish.com"
	stallTimeout      = 30 * time.Second // stalled this long → try ICE restart (VPN/network change)
	stallHardTimeout  = 3 * time.Minute  // stalled this long → give up for real
	stallRejoinAfter  = 20 * time.Second // after stallTimeout: ICE restarts failed → rejoin as a new sender
	sctpMinCwnd       = 16 * 1024
	connectRetryAfter = 15 * time.Second // receiver present but not connected this long → start over
	statsInterval     = 2 * time.Second  // sender->server stats cadence
)

// ============================================================================
// Helpers: bitmap / base64url / AES-GCM / share URL
// ============================================================================

// Bitmap layout matches the browser: one bit per seq, LSB-first within byte:
//
//	bm[idx>>3] |= 1 << (idx & 7)
func newBitmap(numBits int) []byte {
	if numBits <= 0 {
		return nil
	}
	return make([]byte, (numBits+7)/8)
}

func setBit(bm []byte, idx int) {
	bm[idx>>3] |= 1 << uint(idx&7)
}

func getBit(bm []byte, idx int) bool {
	if bm == nil || idx>>3 >= len(bm) {
		return false
	}
	return (bm[idx>>3]>>uint(idx&7))&1 == 1
}

func countSetBits(bm []byte) int {
	c := 0
	for _, b := range bm {
		c += bits.OnesCount8(b)
	}
	return c
}

var b64URL = base64.RawURLEncoding

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// chunkIV builds the per-chunk IV: BE32(fileIdx) || BE64(seq). seq restarts
// at 0 for every file of a batch, so fileIdx in the IV is what keeps
// (key, IV) pairs unique — GCM nonce reuse would be fatal. fileIdx=0 keeps
// single-file transfers byte-identical to pre-batch clients.
func chunkIV(seq uint32, fileIdx uint32) []byte {
	iv := make([]byte, ivLength)
	binary.BigEndian.PutUint32(iv[0:], fileIdx)
	binary.BigEndian.PutUint64(iv[4:], uint64(seq))
	return iv
}

func encryptChunk(aead cipher.AEAD, pt []byte, seq uint32, fileIdx uint32) []byte {
	return aead.Seal(nil, chunkIV(seq, fileIdx), pt, nil)
}

func decryptChunk(aead cipher.AEAD, ct []byte, seq uint32, fileIdx uint32) ([]byte, error) {
	return aead.Open(nil, chunkIV(seq, fileIdx), ct, nil)
}

type shareTarget struct {
	server string
	room   string
	keyB64 string
	relay  bool
}

// parseFragmentParams returns each `name=value` pair found in the fragment.
func parseFragmentParams(frag string) map[string]string {
	out := map[string]string{}
	if frag == "" {
		return out
	}
	for _, kv := range strings.Split(frag, "&") {
		eq := strings.Index(kv, "=")
		if eq < 0 {
			continue
		}
		out[kv[:eq]] = kv[eq+1:]
	}
	return out
}

// stripPastedQuotes removes quote characters left around a pasted link.
// Chat and notes apps turn '...' into typographic quotes, which the shell
// then passes through as part of the argument - the key picked up a trailing
// quote and failed to decode ("illegal base64 data at input byte 43").
func stripPastedQuotes(s string) string {
	return strings.Trim(strings.TrimSpace(s), "'\"\u2018\u2019\u201c\u201d\u00ab\u00bb`")
}

func parseShareTarget(arg, fallbackServer string) (shareTarget, error) {
	arg = stripPastedQuotes(arg)
	out := shareTarget{server: fallbackServer}
	applyFrag := func(frag string) {
		params := parseFragmentParams(frag)
		out.keyB64 = params["k"]
		if v := params["relay"]; v == "1" || v == "true" {
			out.relay = true
		}
	}
	if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") {
		u, err := url.Parse(arg)
		if err != nil {
			return out, fmt.Errorf("parse url: %w", err)
		}
		out.server = u.Scheme + "://" + u.Host
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) < 2 || parts[0] != "r" {
			return out, fmt.Errorf("URL must be of form server/r/ROOM[#k=KEY]")
		}
		out.room = parts[1]
		applyFrag(u.Fragment)
		return out, nil
	}
	if hashIdx := strings.Index(arg, "#"); hashIdx >= 0 {
		out.room = arg[:hashIdx]
		applyFrag(arg[hashIdx+1:])
		return out, nil
	}
	out.room = arg
	return out, nil
}

// hashFilePrefix returns hex-encoded SHA-256 of the first prefixHashSize
// bytes of file (or the whole file if smaller). Resume safety check.
func hashFilePrefix(path string, total int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	n := int64(prefixHashSize)
	if total < n {
		n = total
	}
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil && err != io.EOF {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileFull(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ============================================================================
// Signaling
// ============================================================================

type sigMsg struct {
	Caps      map[string]int64           `json:"caps,omitempty"`
	Type      string                     `json:"type"`
	From      string                     `json:"from,omitempty"`
	To        string                     `json:"to,omitempty"`
	PeerID    string                     `json:"peerId,omitempty"`
	Role      string                     `json:"role,omitempty"`
	Reason    string                     `json:"reason,omitempty"`
	SDP       *webrtc.SessionDescription `json:"sdp,omitempty"`
	Candidate *webrtc.ICECandidateInit   `json:"candidate,omitempty"`
	PcIdx     *int                       `json:"pcIdx,omitempty"`
}

func toWSURL(server, room string) (string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	scheme := "wss"
	if u.Scheme == "http" {
		scheme = "ws"
	}
	return fmt.Sprintf("%s://%s/ws/%s", scheme, u.Host, room), nil
}

// newPeerToken returns a stable per-process token. Reconnecting the
// signaling socket with the same token keeps our peerId server-side, so the
// other party sees no join/left churn across network changes.
func newPeerToken() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return b64URL.EncodeToString(b)
}

func dialSignaling(server, room, peerToken string) (*safeWS, error) {
	wsURL, err := toWSURL(server, room)
	if err != nil {
		return nil, err
	}
	if peerToken != "" {
		wsURL += "?peer=" + peerToken
	}
	c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		return nil, err
	}
	return &safeWS{conn: c, url: wsURL}, nil
}

func createRoom(server string) (string, error) {
	resp, err := http.Post(server+"/api/rooms", "application/json", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("create-room status %d", resp.StatusCode)
	}
	var r struct {
		Room string `json:"room"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", err
	}
	if r.Room == "" {
		return "", fmt.Errorf("server returned empty room id")
	}
	return r.Room, nil
}

func fetchICE(server string) ([]webrtc.ICEServer, error) {
	resp, err := http.Get(server + "/api/turn")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		IceServers []struct {
			URLs       any    `json:"urls"`
			Username   string `json:"username,omitempty"`
			Credential string `json:"credential,omitempty"`
		} `json:"iceServers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	out := make([]webrtc.ICEServer, 0, len(r.IceServers))
	for _, s := range r.IceServers {
		var urls []string
		switch v := s.URLs.(type) {
		case string:
			urls = []string{v}
		case []any:
			for _, x := range v {
				if str, ok := x.(string); ok {
					urls = append(urls, str)
				}
			}
		}
		out = append(out, webrtc.ICEServer{
			URLs:       urls,
			Username:   s.Username,
			Credential: s.Credential,
		})
	}
	return out, nil
}

// safeWS wraps a *websocket.Conn with a mutex; gorilla/websocket forbids
// concurrent writers and pion ICE callbacks fire on background goroutines.
type safeWS struct {
	conn   *websocket.Conn
	mu     sync.Mutex
	url    string
	closed atomic.Bool
}

func (s *safeWS) write(m sigMsg) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return fmt.Errorf("signaling disconnected")
	}
	return s.conn.WriteJSON(m)
}

// writeRaw sends a pre-marshalled JSON payload (e.g. stats reports that
// don't fit the sigMsg shape).
func (s *safeWS) writeRaw(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return fmt.Errorf("signaling disconnected")
	}
	return s.conn.WriteMessage(websocket.TextMessage, b)
}

func (s *safeWS) readJSON(v any) error {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c == nil {
		return fmt.Errorf("signaling disconnected")
	}
	return c.ReadJSON(v)
}

func (s *safeWS) close() {
	s.closed.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

// reconnectWithBackoff re-dials the same URL (same ?peer= token → same
// peerId server-side). Returns false once the caller closed us or the
// retry budget is spent. VPN toggles and sleep/wake land here.
func (s *safeWS) reconnectWithBackoff(giveUp func() bool) bool {
	for attempt := 1; attempt <= 20; attempt++ {
		if s.closed.Load() || (giveUp != nil && giveUp()) {
			return false
		}
		delay := time.Duration(1<<uint(min(attempt-1, 4))) * time.Second // 1,2,4,8,16,16...
		if delay > 10*time.Second {
			delay = 10 * time.Second
		}
		time.Sleep(delay)
		if s.closed.Load() || (giveUp != nil && giveUp()) {
			return false
		}
		c, _, err := websocket.DefaultDialer.Dial(s.url, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ws] reconnect attempt %d failed: %v\n", attempt, err)
			continue
		}
		s.mu.Lock()
		if s.conn != nil {
			_ = s.conn.Close()
		}
		s.conn = c
		s.mu.Unlock()
		if !knockingOnFullRoom() {
			fmt.Fprintf(os.Stderr, "[ws] reconnected (attempt %d)\n", attempt)
		}
		return true
	}
	return false
}

// ============================================================================
// Main entry
// ============================================================================

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cleanupStaleBinary()
	switch os.Args[1] {
	case "send":
		runSend(os.Args[2:])
	case "recv":
		runRecv(os.Args[2:])
	case "update":
		runUpdate()
	case "open":
		runOpen(os.Args[2:])
	case "register":
		runRegister(os.Args[2:])
	case "--version", "-v", "version":
		fmt.Println(Version)
		return
	case "--help", "-h", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `beamdrop CLI - high-speed P2P file transfer

Usage:
  beamdrop send <file> [--server URL] [--relay]
  beamdrop recv <url>             # share URL printed by 'send' (must include #k=KEY)
  beamdrop recv <room#k=KEY> [--server URL] [--relay]
  beamdrop update                 # download the latest release in place
  beamdrop register [--remove]    # let beamdrop:// links (web page's "receive
                                  # with the app" button) open this CLI
  beamdrop --version              # print current version

Flags:
  --server URL  override signaling server (default: https://p2p.draft-publish.com)
  --relay       force-route through Cloudflare TURN over TLS:443. Bypasses
                cellular carrier UDP/P2P shaping. Use when a mobile-network
                transfer crawls; otherwise leave off.
`)
	os.Exit(1)
}

func die(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	holdWindowIfNeeded()
	os.Exit(1)
}

// flags is the parsed result of parseFlags.
type flags struct {
	server    string
	relay     bool
	chunkSize int64
	pos       []string
}

func parseFlags(args []string) flags {
	out := flags{server: defaultServer}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--server":
			i++
			if i < len(args) {
				out.server = args[i]
			}
		case "--relay":
			out.relay = true
		case "--chunk":
			i++
			if i < len(args) {
				if v, err := strconv.ParseInt(args[i], 10, 64); err == nil {
					out.chunkSize = v
				}
			}
		default:
			out.pos = append(out.pos, a)
		}
	}
	return out
}

// tailscaleULA is the IPv6 prefix Tailscale assigns to every node; an
// interface carrying one of these addresses is the Tailscale tunnel.
var tailscaleULA = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

// newDirectAPI returns a UDP-only *webrtc.API that does not gather ICE
// candidates on Tailscale interfaces. pion gives every host candidate the
// same priority, so with both peers on one tailnet ICE happily nominates the
// tunnel pair even on a shared LAN - measured CLI->CLI 12MB/s (1GB, bursts of
// 8% loss) through the tunnel vs. 43-80MB/s on the same 2.5GbE LAN direct.
// Set BEAMDROP_ALLOW_TAILSCALE=1 to keep the old behaviour.
func newDirectAPI() *webrtc.API {
	if os.Getenv("BEAMDROP_ALLOW_TAILSCALE") == "1" {
		return webrtc.NewAPI()
	}
	skip := map[string]bool{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			if strings.Contains(strings.ToLower(ifc.Name), "tailscale") {
				skip[ifc.Name] = true
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && tailscaleULA.Contains(p.Addr()) {
					skip[ifc.Name] = true
					break
				}
			}
		}
	}
	se := webrtc.SettingEngine{}
	// SCTP has a loss-based congestion control of its own underneath ours.
	// On a lossy path it shrinks a connection's window to one packet and
	// backs its retransmit timer off to a minute, and megabytes sit queued
	// in that connection while the others run (measured at 15% loss: 4 MB
	// stuck, and the bitmap reports on the control channel arriving seconds
	// late). Keep it from going below TCP's initial window (10 packets) and
	// cap the timer; the pacing above stays the real limit.
	se.SetSCTPMinCwnd(sctpMinCwnd)
	se.SetSCTPRTOMax(2 * time.Second)
	se.SetInterfaceFilter(func(name string) bool { return !skip[name] })
	return webrtc.NewAPI(webrtc.WithSettingEngine(se))
}

// newRelayAPI returns a *webrtc.API whose ICE agent gathers TCP candidates.
// pion v4 defaults to UDP-only network types, which silently drops every
// turn:host:port?transport=tcp / turns:host:443 URL on the floor (the
// candidate pool ends up empty and ICE fails with "no candidate pairs").
func newRelayAPI() *webrtc.API {
	se := webrtc.SettingEngine{}
	se.SetNetworkTypes([]webrtc.NetworkType{
		webrtc.NetworkTypeUDP4,
		webrtc.NetworkTypeUDP6,
		webrtc.NetworkTypeTCP4,
		webrtc.NetworkTypeTCP6,
	})
	return webrtc.NewAPI(webrtc.WithSettingEngine(se))
}

// filterRelayTLS narrows iceServers to only the TLS:443 turns: URL,
// dropping STUN and other TURN candidates. Used together with
// ICETransportPolicyRelay to force every ICE pair through TLS/443/TCP -
// the path that survives mobile-carrier UDP/P2P shaping (mimics HTTPS).
func filterRelayTLS(iceServers []webrtc.ICEServer) []webrtc.ICEServer {
	out := make([]webrtc.ICEServer, 0, len(iceServers))
	for _, s := range iceServers {
		var keep []string
		for _, u := range s.URLs {
			lu := strings.ToLower(u)
			if strings.HasPrefix(lu, "turns:") &&
				strings.Contains(lu, ":443") &&
				strings.Contains(lu, "transport=tcp") {
				keep = append(keep, u)
			}
		}
		if len(keep) > 0 {
			out = append(out, webrtc.ICEServer{
				URLs:       keep,
				Username:   s.Username,
				Credential: s.Credential,
			})
		}
	}
	return out
}

func ptr[T any](v T) *T { return &v }

// ============================================================================
// Sender
// ============================================================================

// ccState is the shared token bucket the Phase-1 workers drain. Without it
// the sender pushes at local-SCTP speed into a datagram channel, which on a
// receiver slower than the path (phones) loses most of Phase 1 outright and
// then crawls through a huge reliable-DC retransmit tail - the observed
// "starts at 26MB/s, finishes at 4MB/s" pattern. The probe seeds the rate;
// the Phase F loop steers it by what the receiver's bitmap shows arriving.
type ccState struct {
	mu      sync.Mutex
	enabled bool
	rate    float64 // bytes/sec
	tokens  float64
	last    time.Time
}

func newCC(enabled bool) *ccState {
	return &ccState{enabled: enabled, rate: ccMaxRate, last: time.Now()}
}

func (c *ccState) getRate() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rate
}

func (c *ccState) setRate(r float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rate = math.Min(ccMaxRate, math.Max(ccMinRate, r))
}

func (c *ccState) refillLocked(now time.Time) {
	c.tokens = math.Min(c.rate*0.5, c.tokens+now.Sub(c.last).Seconds()*c.rate)
	c.last = now
}

// consume charges n bytes and sleeps while the bucket is in deficit. At
// ccMaxRate the bucket never runs dry, so the disabled/uncapped cost is two
// arithmetic ops per chunk.
func (c *ccState) consume(n int, abortSig <-chan struct{}) {
	if !c.enabled {
		return
	}
	c.mu.Lock()
	c.refillLocked(time.Now())
	c.tokens -= float64(n)
	deficit := -c.tokens
	rate := c.rate
	c.mu.Unlock()
	for deficit > 0 {
		wait := time.Duration(math.Min(0.25, math.Max(0.005, deficit/rate)) * float64(time.Second))
		select {
		case <-abortSig:
			return
		case <-time.After(wait):
		}
		c.mu.Lock()
		c.refillLocked(time.Now())
		deficit = -c.tokens
		rate = c.rate
		c.mu.Unlock()
	}
}

func runSend(args []string) {
	checkForUpdate()
	fl := parseFlags(args)
	if len(fl.pos) < 1 {
		die(fmt.Errorf("usage: beamdrop send <file>"))
	}
	server := fl.server
	path := fl.pos[0]

	// Experimental: --chunk lets us trade per-message overhead against
	// datagram loss amplification. Safari's SCTP maxMessageSize is 65536,
	// so cap plaintext at 48KB (48K + 4B seq + 16B tag < 64K).
	sendChunkSize := int64(chunkSize)
	if fl.chunkSize > 0 {
		sendChunkSize = fl.chunkSize
		if sendChunkSize < 4*1024 {
			sendChunkSize = 4 * 1024
		}
		if sendChunkSize > 48*1024 {
			sendChunkSize = 48 * 1024
		}
		if sendChunkSize != fl.chunkSize {
			fmt.Fprintf(os.Stderr, "--chunk clamped to %d\n", sendChunkSize)
		}
	}

	// Receiver handoff: when a new receiver replaces the old one (the web
	// page's "receive with the app" button, or simply a reloaded tab), the
	// previous incarnation of this process re-executed us with the same
	// room, key and signaling identity - see handoffToNewReceiver.
	// Sender takeover (ho.takeover): we replace a web page that was sending
	// this file - same room and key, but a new signaling identity.
	ho := takeHandoff()
	takeover := ho != nil && ho.takeover
	if takeover && ho.chunk > 0 {
		sendChunkSize = ho.chunk
	}

	stat, err := os.Stat(path)
	if err != nil {
		die(err)
	}
	totalBytes := stat.Size()
	expectedChunks := int((totalBytes + sendChunkSize - 1) / sendChunkSize)
	if expectedChunks == 0 {
		expectedChunks = 1
	}

	fmt.Printf("File: %s (%s, %d chunks)\n", filepath.Base(path), formatBytes(totalBytes), expectedChunks)

	prefixHash, err := hashFilePrefix(path, totalBytes)
	if err != nil {
		die(fmt.Errorf("prefix hash: %w", err))
	}

	keyBytes := make([]byte, 32)
	if ho != nil {
		keyBytes = ho.key
	} else if _, err := rand.Read(keyBytes); err != nil {
		die(fmt.Errorf("generate key: %w", err))
	}
	keyB64 := b64URL.EncodeToString(keyBytes)
	aead, err := newAEAD(keyBytes)
	if err != nil {
		die(err)
	}

	var room string
	if ho != nil {
		room = ho.room
	} else if room, err = createRoom(server); err != nil {
		die(fmt.Errorf("createRoom: %w", err))
	}
	shareURL := fmt.Sprintf("%s/r/%s#k=%s", server, room, keyB64)
	if fl.relay {
		// Carry the relay hint in the URL so the receiver also force-routes
		// through TURN/TLS:443. Otherwise ICE on the receiver's side might
		// pick a faster (UDP) candidate that the carrier then shapes anyway.
		shareURL += "&relay=1"
	}
	if ho == nil {
		printShareInstructions(room, shareURL)
	} else if ho.rejoin {
		fmt.Printf("Reconnecting (room %s, same share link).\n", room)
	} else if takeover {
		// The share link already exists (the page made it) - no box, no QR.
		fmt.Printf("Taking over the send from the browser (room %s, same share link).\n", room)
	}

	iceServers, err := fetchICE(server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warn: fetchICE failed: %v (using STUN only)\n", err)
		iceServers = []webrtc.ICEServer{{URLs: []string{"stun:stun.l.google.com:19302"}}}
	}
	pcConfig := webrtc.Configuration{ICEServers: iceServers}
	pcAPI := newDirectAPI() // UDP-only, skips Tailscale - fine for direct/UDP-TURN paths
	if fl.relay {
		filtered := filterRelayTLS(iceServers)
		if len(filtered) == 0 {
			die(fmt.Errorf("--relay requested but no TLS:443 TURN URL available from %s/api/turn", server))
		}
		pcConfig.ICEServers = filtered
		pcConfig.ICETransportPolicy = webrtc.ICETransportPolicyRelay
		pcAPI = newRelayAPI() // pion v4 won't gather TCP candidates without this
		fmt.Println("Relay mode: forcing all traffic through TURN over TLS:443")
	}

	peerToken := newPeerToken()
	if ho != nil && !takeover {
		peerToken = ho.token // same peerId server-side: the new receiver sees no churn
	}
	ws, err := dialSignaling(server, room, peerToken)
	// Rejoining after an outage: the line may well still be down. Keep
	// trying for as long as the stall watchdog would have waited.
	for t0 := time.Now(); err != nil && ho != nil && ho.rejoin && time.Since(t0) < stallHardTimeout; {
		time.Sleep(3 * time.Second)
		ws, err = dialSignaling(server, room, peerToken)
	}
	if err != nil {
		die(fmt.Errorf("dial signaling: %w", err))
	}
	defer ws.close()

	// In --relay mode use a single PC. Allocating four parallel TURN
	// allocations over TLS:443 from the same mobile IP appears to hit
	// per-IP simultaneous-allocation limits at Cloudflare or in Chrome
	// itself, with most allocations silently failing - so the DCs never
	// open and the receiver tab sits at 'シグナリングサーバーに接続中'.
	// Reliability path doesn't benefit from 4 parallel SCTPs the way
	// datagram does (TCP serializes anyway), so 1 PC is plenty.
	effectivePCs := numPCs
	if fl.relay {
		effectivePCs = 1
	}
	pcs := make([]*webrtc.PeerConnection, effectivePCs)
	for i := 0; i < effectivePCs; i++ {
		pc, err := pcAPI.NewPeerConnection(pcConfig)
		if err != nil {
			die(err)
		}
		pcs[i] = pc
		defer pc.Close()
	}

	// Extra connections, added once we know the receiver is a browser that
	// wants reliable channels (see below). Indexed by pcIdx >= effectivePCs.
	var extraMu sync.Mutex
	extraPCs := map[int]*webrtc.PeerConnection{}
	pcAt := func(idx int) *webrtc.PeerConnection {
		if idx >= 0 && idx < effectivePCs {
			return pcs[idx]
		}
		extraMu.Lock()
		defer extraMu.Unlock()
		return extraPCs[idx]
	}

	var remotePeerID atomic.Value
	// offerBroadcast: takeover joined a room that already holds the receiver.
	// The server never tells a joiner who else is there, so offers and ICE go
	// out without "to" (= to the other peer) until its answer names it.
	var offerBroadcast atomic.Bool
	var peerChunkHint atomic.Int64 // receiver's preferred chunk size (WS "hello")
	everConnected := make([]atomic.Bool, effectivePCs)
	iceRestartReq := make(chan int, effectivePCs*2)

	for i, pc := range pcs {
		idx := i
		pc.OnICECandidate(func(c *webrtc.ICECandidate) {
			if c == nil {
				dbgf("[pc%d] ICE gathering done\n", idx)
				return
			}
			ci := c.ToJSON()
			dbgf("[pc%d] local cand: %s\n", idx, ci.Candidate)
			rid, _ := remotePeerID.Load().(string)
			if rid == "" && !offerBroadcast.Load() {
				return
			}
			_ = ws.write(sigMsg{Type: "ice", To: rid, Candidate: &ci, PcIdx: ptr(idx)})
		})
		pc.OnICEConnectionStateChange(func(s webrtc.ICEConnectionState) {
			dbgf("[pc%d] ICE state: %s\n", idx, s.String())
		})
		pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
			dbgf("[pc%d] PC state: %s\n", idx, s.String())
			if s == webrtc.PeerConnectionStateConnected {
				everConnected[idx].Store(true)
			}
			// A network change (VPN off, Wi-Fi switch) lands here. The DCs
			// survive the stall, so a successful ICE restart resumes the
			// transfer where it left off.
			if (s == webrtc.PeerConnectionStateDisconnected || s == webrtc.PeerConnectionStateFailed) && everConnected[idx].Load() {
				select {
				case iceRestartReq <- idx:
				default:
				}
			}
		})
	}

	dataDCs := make([]*webrtc.DataChannel, effectivePCs)
	bufLow := make([]chan struct{}, effectivePCs)
	// In --relay mode (TURN over TLS:443), the underlying transport is
	// already TCP/TLS and reliable end-to-end; running datagram-mode data
	// DCs on top just adds an unnecessary application-layer retransmit
	// loop that fights SCTP's own congestion control. Make them reliable+
	// ordered so SCTP handles loss directly.
	for i, pc := range pcs {
		idx := i
		dcInit := &webrtc.DataChannelInit{}
		if fl.relay {
			dcInit.Ordered = ptr(true)
			// MaxRetransmits left nil = full reliability
		} else {
			dcInit.Ordered = ptr(false)
			dcInit.MaxRetransmits = ptr(uint16(0))
		}
		dc, err := pc.CreateDataChannel(fmt.Sprintf("file-%d", idx), dcInit)
		if err != nil {
			die(err)
		}
		dc.SetBufferedAmountLowThreshold(bufferedLow)
		ch := make(chan struct{}, 1)
		bufLow[idx] = ch
		dc.OnBufferedAmountLow(func() {
			select {
			case ch <- struct{}{}:
			default:
			}
		})
		dataDCs[idx] = dc
	}
	// A second, reliable+ordered set of data channels ("rel-N"). Browser
	// receivers do far better on these: a 16KB chunk is ~14 packets and on
	// a datagram channel one lost packet voids it, which made Chrome
	// receivers saw-tooth at well under half their capacity (measured
	// CLI -> Chrome on a Mac: 6.8 MB/s datagram vs 33.5 MB/s reliable, zero
	// retransmit overhead). Which set to use is decided once the receiver's
	// capabilities and the route are known; the idle set costs nothing.
	// Receivers treat any non-"control" channel as data, old ones included.
	var relDCs []*webrtc.DataChannel
	var relBufLow []chan struct{}
	if !fl.relay {
		relDCs = make([]*webrtc.DataChannel, effectivePCs)
		relBufLow = make([]chan struct{}, effectivePCs)
		for i, pc := range pcs {
			dc, err := pc.CreateDataChannel(fmt.Sprintf("rel-%d", i), &webrtc.DataChannelInit{Ordered: ptr(true)})
			if err != nil {
				die(err)
			}
			dc.SetBufferedAmountLowThreshold(bufferedLow)
			ch := make(chan struct{}, 1)
			relBufLow[i] = ch
			dc.OnBufferedAmountLow(func() {
				select {
				case ch <- struct{}{}:
				default:
				}
			})
			relDCs[i] = dc
		}
	}
	controlDC, err := pcs[0].CreateDataChannel("control", &webrtc.DataChannelInit{Ordered: ptr(true)})
	if err != nil {
		die(err)
	}

	// retransmit DC: reliable + ordered (no MaxRetransmits / MaxPacketLifeTime).
	// Phase 2 retransmits flow over this DC instead of round-robining across
	// the four datagram-mode file-N DCs. On lossy links (mobile cellular
	// observed at ~80% packet loss) datagram retransmits compound the loss
	// and the bitmap-driven repeat-send blows up bandwidth use; letting SCTP
	// retry on the wire converges far faster. Phase 1 stays on the file-N
	// DCs for max throughput on healthy links.
	retransmitDC, err := pcs[0].CreateDataChannel("retransmit", &webrtc.DataChannelInit{Ordered: ptr(true)})
	if err != nil {
		die(err)
	}
	retransmitDC.SetBufferedAmountLowThreshold(bufferedLow)
	retransmitBufLow := make(chan struct{}, 1)
	retransmitDC.OnBufferedAmountLow(func() {
		select {
		case retransmitBufLow <- struct{}{}:
		default:
		}
	})

	totalDCs := effectivePCs + len(relDCs) + 2 // file-N + rel-N per PC, 1 control, 1 retransmit
	openCh := make(chan struct{}, totalDCs)
	for _, dc := range dataDCs {
		dc.OnOpen(func() { openCh <- struct{}{} })
	}
	for _, dc := range relDCs {
		dc.OnOpen(func() { openCh <- struct{}{} })
	}
	controlDC.OnOpen(func() { openCh <- struct{}{} })
	retransmitDC.OnOpen(func() { openCh <- struct{}{} })

	var (
		recvBitmapMu  sync.Mutex
		recvBitmap    []byte
		recvBitmapVer int64
		drainRate     float64 // EWMA of receiver absorption, bytes/sec (guarded by recvBitmapMu)
		lastAckTime   time.Time
		lastAckCount  int
	)
	var transferComplete atomic.Bool
	var bytesPushed atomic.Int64

	resumeBitmapCh := make(chan []byte, 1)
	var resumeDelivered atomic.Bool
	var peerProbeCap atomic.Bool
	var peerWantsReliable atomic.Bool // receiver asked for reliable data channels
	var peerWantsWT atomic.Bool       // receiver can take the chunks over WebTransport (wt.go)
	wtReplyCh := make(chan wtReply, 1)
	probeResultCh := make(chan [2]int64, 1) // {bytesReceived, durationMs}

	controlDC.OnMessage(func(msg webrtc.DataChannelMessage) {
		if !msg.IsString {
			return
		}
		var m struct {
			Type          string         `json:"type"`
			Version       int64          `json:"version"`
			Received      int            `json:"received"`
			Data          string         `json:"data"`
			Caps          map[string]int `json:"caps"`
			BytesReceived int64          `json:"bytesReceived"`
			DurationMs    int64          `json:"durationMs"`
			I             int            `json:"i"`
			N             int            `json:"n"`
			Later         int            `json:"later"`
			Reason        string         `json:"reason"`
		}
		if err := json.Unmarshal(msg.Data, &m); err != nil {
			return
		}
		switch m.Type {
		case "wt-ready", "wt-fail":
			select {
			case wtReplyCh <- wtReply{ok: m.Type == "wt-ready", idx: m.I, conns: m.N, later: m.Later == 1, reason: m.Reason}:
			default:
			}
		case "resume":
			if m.Caps["probe"] == 1 {
				peerProbeCap.Store(true)
			}
			if m.Caps["reliable"] == 1 {
				peerWantsReliable.Store(true)
			}
			if m.Caps["wt"] == 1 {
				peerWantsWT.Store(true)
			}
			if resumeDelivered.Swap(true) {
				return
			}
			bm, derr := b64URL.DecodeString(m.Data)
			if derr != nil {
				return
			}
			select {
			case resumeBitmapCh <- bm:
			default:
			}
		case "probe-result":
			select {
			case probeResultCh <- [2]int64{m.BytesReceived, m.DurationMs}:
			default:
			}
		case "bitmap":
			recvBitmapMu.Lock()
			defer recvBitmapMu.Unlock()
			if m.Version <= recvBitmapVer {
				return
			}
			bm, derr := b64URL.DecodeString(m.Data)
			if derr != nil {
				return
			}
			recvBitmap = bm
			recvBitmapVer = m.Version
			// Observed absorption rate: bytes newly acked per second between
			// bitmap updates. This is the receiver telling us exactly how
			// fast it can actually drink - the congestion controller clamps
			// to it instead of hunting for it.
			acked := countSetBits(bm)
			now := time.Now()
			if !lastAckTime.IsZero() {
				dt := now.Sub(lastAckTime).Seconds()
				if dt > 0.05 && acked > lastAckCount {
					inst := float64(acked-lastAckCount) * float64(sendChunkSize) / dt
					if drainRate == 0 {
						drainRate = inst
					} else {
						drainRate = drainRate*0.7 + inst*0.3
					}
				}
			}
			lastAckTime = now
			lastAckCount = acked
			// Treat a fully-set bitmap as proof of completion. The
			// receiver's explicit {type:"complete"} can be delayed by
			// OPFS finalize (worker write queue drain on slow NAND) or
			// lost if the control DC has issues, so don't depend on it
			// alone - the bitmap is the truth.
			if countSetBits(bm) >= expectedChunks {
				transferComplete.Store(true)
			}
		case "complete":
			transferComplete.Store(true)
		}
	})

	// receiverGone: the receiver left mid-transfer. A new one restarts us via
	// handoff; until then there is nobody to send to.
	var receiverGone atomic.Bool
	var offeredAt atomic.Int64 // unix ms of the last offer round (0 = no receiver yet)
	sendOffers := func(peerID string) {
		remotePeerID.Store(peerID)
		offeredAt.Store(time.Now().UnixMilli())
		for i, pc := range pcs {
			pcIdx := i
			p := pc
			go func() {
				// Already offered (to a receiver that then lost its signaling
				// identity during an outage and came back as a new peer): a
				// second CreateOffer is refused in have-local-offer, and the
				// newcomer would wait forever. Send it the pending offer.
				if p.SignalingState() == webrtc.SignalingStateHaveLocalOffer {
					if ld := p.LocalDescription(); ld != nil {
						dbgf("[pc%d] re-sending pending offer to %s\n", pcIdx, peerID)
						_ = ws.write(sigMsg{Type: "offer", To: peerID, SDP: ld, PcIdx: ptr(pcIdx)})
						return
					}
				}
				offer, err := p.CreateOffer(nil)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[pc%d] CreateOffer error: %v\n", pcIdx, err)
					return
				}
				if err := p.SetLocalDescription(offer); err != nil {
					fmt.Fprintf(os.Stderr, "[pc%d] SetLocalDescription error: %v\n", pcIdx, err)
					return
				}
				dbgf("[pc%d] sending offer to %s\n", pcIdx, peerID)
				_ = ws.write(sigMsg{Type: "offer", To: peerID, SDP: &offer, PcIdx: ptr(pcIdx)})
			}()
		}
	}
	if ho != nil && !takeover {
		// The new receiver joined before this process existed, so no
		// peer-joined will arrive for it - offer right away.
		fmt.Printf("Receiver changed - restarting the transfer for the new receiver.\n")
		sendOffers(ho.peer)
	}
	takeoverOffered := false

	wsErr := make(chan error, 1)
	rejoinFullTries := 0
	go func() {
		for {
			var msg sigMsg
			if err := ws.readJSON(&msg); err != nil {
				// Signaling drop ≠ transfer failure: data flows P2P. Re-dial
				// with the same peer token (VPN toggle, sleep/wake, server
				// bounce) and keep going; die only when retries are spent.
				if transferComplete.Load() || ws.closed.Load() {
					return
				}
				if !knockingOnFullRoom() {
					fmt.Fprintf(os.Stderr, "[ws] signaling lost: %v - reconnecting\n", err)
				}
				if ws.reconnectWithBackoff(func() bool { return transferComplete.Load() }) {
					continue
				}
				select {
				case wsErr <- fmt.Errorf("signaling reconnect failed: %w", err):
				default:
				}
				return
			}
			idx := 0
			if msg.PcIdx != nil {
				idx = *msg.PcIdx
			}
			if pcAt(idx) == nil {
				idx = 0
			}
			dbgf("[ws] recv type=%s peer=%s pcIdx=%d\n", msg.Type, msg.PeerID, idx)
			switch msg.Type {
			case "joined":
				// Role "guest" means the receiver is already in the room
				// (no peer-joined will come for it) - offer now. That is
				// the normal case for a takeover, and it also happens when
				// a scripted receiver opens the link before our own
				// signaling connection is up (seen on a lossy line).
				// Role "host" = empty room: wait for peer-joined as usual.
				if msg.Role == "guest" && !takeoverOffered {
					takeoverOffered = true
					if prev, _ := remotePeerID.Load().(string); prev == "" {
						dbgf("[ws] receiver already in the room -> broadcasting offers\n")
						offerBroadcast.Store(true)
						sendOffers("")
					}
				}
			case "hello":
				// Receiver capability advertisement - arrives during ICE
				// setup, well before we build the meta.
				if h, ok := msg.Caps["chunkHint"]; ok && h >= 4096 && h <= 48*1024 {
					peerChunkHint.Store(h)
					dbgf("[ws] receiver chunk hint: %d\n", h)
				}
				if msg.Caps["reliable"] == 1 {
					peerWantsReliable.Store(true)
				}
				if msg.Caps["wt"] == 1 {
					peerWantsWT.Store(true)
				}
			case "peer-joined":
				if prev, _ := remotePeerID.Load().(string); prev != "" && prev != msg.PeerID {
					// A different receiver took over the room. Everything
					// in flight was addressed to the old one; start clean.
					handoffToNewReceiver(handoff{room: room, key: keyBytes, token: peerToken, peer: msg.PeerID}, ws, pcs)
					return
				}
				dbgf("[ws] peer-joined -> creating offer for %d pc(s)\n", len(pcs))
				sendOffers(msg.PeerID)
			case "answer":
				if prev, _ := remotePeerID.Load().(string); prev == "" && msg.From != "" {
					remotePeerID.Store(msg.From) // broadcast offer: now we know the receiver
				}
				if msg.SDP != nil && pcAt(idx) != nil {
					_ = pcAt(idx).SetRemoteDescription(*msg.SDP)
				}
			case "ice":
				if msg.Candidate != nil && pcAt(idx) != nil {
					_ = pcAt(idx).AddICECandidate(*msg.Candidate)
				}
			case "peer-left":
				// Not fatal: the receiver may be switching to the CLI (or
				// reloading). Keep listening - a new peer-joined restarts
				// the transfer for it; if nobody comes, the stall watchdog
				// (or the 10-minute connect timeout) ends the wait.
				if !transferComplete.Load() {
					receiverGone.Store(true)
					fmt.Fprintf(os.Stderr, "\nReceiver left - waiting for it (or a new receiver) to join...\n")
				}
			case "error":
				// Rejoining after an outage: our "leave" may never have reached
				// the server, which then holds the old slot until it notices
				// the dead socket and its reconnect grace runs out. Keep
				// knocking - the socket was closed on us, so the next read
				// fails and re-dials.
				if msg.Reason == "room_full" && ho != nil && ho.rejoin && rejoinFullTries < 90 {
					rejoinFullTries++
					continue
				}
				select {
				case wsErr <- fmt.Errorf("signaling error: %s", msg.Reason):
				default:
				}
				return
			}
		}
	}()

	fmt.Println("Waiting for receiver...")
	opened := 0
	openTimeout := time.NewTimer(10 * time.Minute)
	defer openTimeout.Stop()
	openTick := time.NewTicker(time.Second)
	// Each retry waits longer (15 s, 30 s, ...) so a path that is merely
	// slow to connect is not restarted forever.
	connectTries, _ := strconv.Atoi(os.Getenv("BEAMDROP_CONNECT_TRIES"))
	connectWait := connectRetryAfter.Milliseconds() * int64(connectTries+1)
	defer openTick.Stop()
	for opened < totalDCs {
		select {
		case <-openCh:
			opened++
		case <-openTick.C:
			// The receiver is here but a connection did not come up. On a
			// lossy path a handshake now and then never completes (seen at
			// 15% loss: three of four connections up in seconds, the fourth
			// still not after ten minutes). Nothing has been sent yet, so
			// start over with fresh connections.
			if at := offeredAt.Load(); at > 0 && time.Now().UnixMilli()-at > connectWait &&
				!receiverGone.Load() && os.Getenv("BEAMDROP_NO_REJOIN") != "1" {
				os.Setenv("BEAMDROP_CONNECT_TRIES", strconv.Itoa(connectTries+1))
				rejoinAsNewSender(room, keyBytes, sendChunkSize, ws, pcs, "a connection to the receiver did not come up - trying again with fresh connections")
			}
		case err := <-wsErr:
			die(err)
		case <-openTimeout.C:
			die(fmt.Errorf("timeout waiting for receiver to connect"))
		}
	}
	fmt.Println("Connected, starting transfer.")
	if r := describeRoute(pcs); r != "" {
		fmt.Println(r)
	}

	// Adopt the receiver's chunk-size hint (WebKit receivers ask for bigger
	// chunks - their per-message delivery cost dominates; +39% on iPad).
	// An explicit --chunk wins; relay keeps the default (reliable path).
	if h := peerChunkHint.Load(); h > 0 && fl.chunkSize == 0 && !fl.relay {
		sendChunkSize = h
		expectedChunks = int((totalBytes + sendChunkSize - 1) / sendChunkSize)
		if expectedChunks == 0 {
			expectedChunks = 1
		}
		fmt.Printf("Using %dKB chunks (receiver hint)\n", sendChunkSize/1024)
	}

	mime := "application/octet-stream"
	metaName := filepath.Base(path)
	if takeover && ho.name != "" {
		metaName = ho.name // what the page announced; the local copy may be renamed
	}
	metaJSON, _ := json.Marshal(map[string]any{
		"type":            "meta",
		"name":            metaName,
		"size":            totalBytes,
		"mime":            mime,
		"chunkSize":       sendChunkSize,
		"totalChunks":     expectedChunks,
		"protocolVersion": protocolVersion,
		"prefixHash":      prefixHash,
	})
	if err := controlDC.SendText(string(metaJSON)); err != nil {
		die(fmt.Errorf("send meta: %w", err))
	}

	// Wait briefly for the receiver to send a "resume" message with its
	// initial bitmap. If they don't, treat as full transfer.
	var resumeBitmap []byte
	select {
	case bm := <-resumeBitmapCh:
		resumeBitmap = bm
		setCount := countSetBits(resumeBitmap)
		if setCount > 0 {
			fmt.Printf("Receiver already has %d/%d chunks - resuming transfer\n", setCount, expectedChunks)
		}
	case <-time.After(resumeWaitTimeout):
		// Fresh transfer (receiver doesn't support resume or has nothing).
	}

	// WebTransport data path (wt.go): a browser receiver on the local network
	// gets the chunks over QUIC instead of the DataChannels. Offered only
	// when it advertised caps.wt and the route is local; if it cannot
	// connect within a few seconds we carry on exactly as before.
	// BEAMDROP_WT=0 disables it, =1 offers it regardless of the route.
	// If the receiver's browser is still asking its user for local network
	// access (Chrome, private IPv4 address), we start on the data channels
	// and move over when the "wt-ready" finally arrives (wtLate).
	var wt *wtSender
	var wtSrv *wtServer
	var wtLate atomic.Pointer[wtSender]
	if wtEnv := os.Getenv("BEAMDROP_WT"); !fl.relay && len(relDCs) > 0 && wtEnv != "0" && peerWantsWT.Load() &&
		(wtEnv == "1" || routeIsLocal(pcs)) {
		wt, wtSrv = negotiateWT(pcs, controlDC, wtReplyCh, transferComplete.Load)
	}
	if wtSrv != nil {
		defer wtSrv.close()
	}
	if wt == nil && wtSrv != nil {
		go func() {
			for r := range wtReplyCh {
				if !r.ok {
					continue
				}
				if s := wtSrv.sender(r); s != nil {
					wtLate.Store(s)
				}
				return
			}
		}()
	}

	// ===== Phase E: bandwidth probe (datagram path only) =====
	// Blast dummy frames for ~1.2s, let the receiver count what actually
	// arrives, and start Phase 1 at 80% of that. Only when the receiver
	// advertised caps.probe (old clients would choke on the reserved seqs)
	// and the file is big enough for the probe to pay for itself.
	// Reliable channels only when the receiver asked AND the path is local.
	// Over a lossy WAN path SCTP's own loss-based congestion control would
	// crawl, which is exactly what the datagram mode exists to avoid.
	// BEAMDROP_RELIABLE=1 / =0 forces it either way.
	useReliable := false
	if wt != nil {
		// No congestion control, probe or extra connections: QUIC does its
		// own. The reliable channels stand by in case the session dies.
		dataDCs, bufLow = relDCs, relBufLow
		fmt.Println("Mode: WebTransport (browser receiver, local route)")
	} else if len(relDCs) > 0 {
		switch os.Getenv("BEAMDROP_RELIABLE") {
		case "1":
			useReliable = true
		case "0":
		default:
			useReliable = peerWantsReliable.Load() && routeIsLocal(pcs)
		}
	}
	if useReliable {
		dataDCs, bufLow = relDCs, relBufLow
		fmt.Println("Mode: reliable channels (receiver asked for them, local route)")
		// One reliable SCTP association is the bottleneck on a slightly
		// lossy path: its own congestion control backs off on every lost
		// packet. Measured to a Pixel over Wi-Fi: ~3 MB/s per connection, 4
		// connections 12.0 MB/s, 8 connections 16.1 MB/s (1GB in 85s -> 64s).
		// Only a receiver that asked for reliable channels gets here, i.e.
		// a browser, and browsers accept any number of connections; the CLI
		// receiver handles exactly numPCs, so it must never see these.
		if os.Getenv("BEAMDROP_EXTRA_PCS") != "0" {
			rid, _ := remotePeerID.Load().(string)
			opened := make(chan struct{}, extraReliablePCs)
			var xDCs []*webrtc.DataChannel
			var xLow []chan struct{}
			for k := 0; k < extraReliablePCs; k++ {
				idx := effectivePCs + k
				pc, err := pcAPI.NewPeerConnection(pcConfig)
				if err != nil {
					break
				}
				defer pc.Close()
				extraMu.Lock()
				extraPCs[idx] = pc
				extraMu.Unlock()
				pc.OnICECandidate(func(c *webrtc.ICECandidate) {
					if c == nil {
						return
					}
					ci := c.ToJSON()
					_ = ws.write(sigMsg{Type: "ice", To: rid, Candidate: &ci, PcIdx: ptr(idx)})
				})
				dc, err := pc.CreateDataChannel(fmt.Sprintf("rel-%d", idx), &webrtc.DataChannelInit{Ordered: ptr(true)})
				if err != nil {
					break
				}
				dc.SetBufferedAmountLowThreshold(bufferedLow)
				low := make(chan struct{}, 1)
				dc.OnBufferedAmountLow(func() {
					select {
					case low <- struct{}{}:
					default:
					}
				})
				dc.OnOpen(func() { opened <- struct{}{} })
				offer, err := pc.CreateOffer(nil)
				if err != nil || pc.SetLocalDescription(offer) != nil {
					break
				}
				_ = ws.write(sigMsg{Type: "offer", To: rid, SDP: &offer, PcIdx: ptr(idx)})
				xDCs = append(xDCs, dc)
				xLow = append(xLow, low)
			}
			// All or nothing, and never wait long: 4 connections work fine.
			got := 0
			deadline := time.After(5 * time.Second)
		waitExtra:
			for got < len(xDCs) {
				select {
				case <-opened:
					got++
				case <-deadline:
					break waitExtra
				}
			}
			if got > 0 && got == len(xDCs) {
				dataDCs = append(append([]*webrtc.DataChannel{}, dataDCs...), xDCs...)
				bufLow = append(append([]chan struct{}{}, bufLow...), xLow...)
				fmt.Printf("Using %d connections (browser receiver)\n", len(dataDCs))
			} else {
				dbgf("[pc] extra connections not ready (%d/%d) - staying with %d\n", got, len(xDCs), len(dataDCs))
			}
		}
	}
	cc := newCC(!fl.relay && !useReliable && wt == nil)
	sendTimes := make([]int64, expectedChunks) // unix ms of last send per seq (atomic)
	if cc.enabled && peerProbeCap.Load() && totalBytes >= probeMinFileSize {
		ps, _ := json.Marshal(map[string]any{"type": "probe-start", "durationMs": probeDurationMS})
		_ = controlDC.SendText(string(ps))
		deadline := time.Now().Add(probeDurationMS * time.Millisecond)
		var pseq atomic.Uint32
		var pwg sync.WaitGroup
		for i := range dataDCs {
			pwg.Add(1)
			go func(dc *webrtc.DataChannel, ch chan struct{}) {
				defer pwg.Done()
				buf := make([]byte, seqHeaderBytes+int(sendChunkSize))
				_, _ = rand.Read(buf[seqHeaderBytes : seqHeaderBytes+4096])
				for time.Now().Before(deadline) {
					for dc.BufferedAmount() > bufferedHigh {
						select {
						case <-ch:
						case <-time.After(100 * time.Millisecond):
						}
						if !time.Now().Before(deadline) {
							return
						}
					}
					binary.BigEndian.PutUint32(buf[:seqHeaderBytes], probeSeqBase+(pseq.Add(1)&0xffff))
					if dc.Send(buf) != nil {
						return
					}
				}
			}(dataDCs[i], bufLow[i])
		}
		pwg.Wait()
		pe, _ := json.Marshal(map[string]any{"type": "probe-end"})
		_ = controlDC.SendText(string(pe))
		select {
		case r := <-probeResultCh:
			if r[0] > 0 && r[1] > 0 {
				measured := float64(r[0]) / float64(r[1]) * 1000
				cc.setRate(math.Min(measured*probeRateFactor, ccInitialCap))
				fmt.Printf("Probe: %s/s measured -> starting at %s/s (slow start)\n",
					formatBytes(int64(measured)), formatBytes(int64(cc.getRate())))
			}
		case <-time.After(probeResultWait):
			cc.setRate(ccInitialCap)
			fmt.Println("Probe: no result - starting at slow-start cap")
		}
	}

	sendStart := time.Now()
	var lastReportMu sync.Mutex
	lastReport := sendStart
	var lastPushed int64

	// abortSig closes when the send is forcibly aborted (stall watchdog or
	// explicit error). Goroutines waiting on DC drains, channel sends, etc.,
	// must include this in their selects so they can unwind cleanly.
	abortSig := make(chan struct{})
	var abortOnce sync.Once
	var abortReason atomic.Value
	abort := func(reason string) {
		abortOnce.Do(func() {
			abortReason.Store(reason)
			close(abortSig)
		})
	}

	// ICE-restart worker: renegotiates a PC after a network change. Offers
	// are retried because the receiver's own signaling may be mid-reconnect.
	restartInFlight := make([]atomic.Bool, effectivePCs)
	go func() {
		for {
			var idx int
			select {
			case <-abortSig:
				return
			case idx = <-iceRestartReq:
			}
			if transferComplete.Load() {
				return
			}
			if !restartInFlight[idx].CompareAndSwap(false, true) {
				continue // already being restarted
			}
			go func(pcIdx int) {
				defer restartInFlight[pcIdx].Store(false)
				pc := pcs[pcIdx]
				forceFirst := os.Getenv("BEAMDROP_TEST_ICERESTART") == "1"
				for attempt := 1; attempt <= 20; attempt++ {
					if transferComplete.Load() {
						return
					}
					st := pc.ConnectionState()
					if st == webrtc.PeerConnectionStateClosed {
						return
					}
					if st == webrtc.PeerConnectionStateConnected && !(forceFirst && attempt == 1) {
						return
					}
					offer, oerr := pc.CreateOffer(&webrtc.OfferOptions{ICERestart: true})
					if oerr == nil && pc.SetLocalDescription(offer) == nil {
						rid, _ := remotePeerID.Load().(string)
						if rid != "" && ws.write(sigMsg{Type: "offer", To: rid, SDP: pc.LocalDescription(), PcIdx: ptr(pcIdx)}) == nil {
							dbgf("[pc%d] ICE restart offer sent (attempt %d)\n", pcIdx, attempt)
						} else {
							dbgf("[pc%d] ICE restart waiting for signaling (attempt %d)\n", pcIdx, attempt)
						}
					} else if oerr != nil {
						fmt.Fprintf(os.Stderr, "[pc%d] ICE restart offer failed: %v\n", pcIdx, oerr)
					}
					select {
					case <-abortSig:
						return
					case <-time.After(3 * time.Second):
					}
					if pc.ConnectionState() == webrtc.PeerConnectionStateConnected {
						dbgf("[pc%d] ICE restart succeeded\n", pcIdx)
						return
					}
				}
			}(idx)
		}
	}()

	// Stall watchdog: 30s without progress -> kick ICE restarts on every PC
	// (VPN toggles often surface as a silent stall before any state change
	// fires). Only give up after stallHardTimeout of continued silence.
	go func() {
		var last int64 = -1
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		stalledSince := time.Time{}
		restartKicked := false
		for {
			select {
			case <-abortSig:
				return
			case <-ticker.C:
			}
			if transferComplete.Load() {
				return
			}
			cur := bytesPushed.Load()
			if cur == last && cur > 0 {
				if stalledSince.IsZero() {
					stalledSince = time.Now()
				}
				d := time.Since(stalledSince)
				if d >= stallTimeout {
					if !restartKicked {
						fmt.Fprintf(os.Stderr, "\n[stall] no progress for %s - attempting to re-establish the connection (network change?)\n", stallTimeout)
						restartKicked = true
					}
					for i := 0; i < effectivePCs; i++ {
						select {
						case iceRestartReq <- i:
						default:
						}
					}
				}
				// ICE restarts had their chance (several attempts since
				// stallTimeout). BEAMDROP_NO_REJOIN=1 keeps the old behaviour.
				if d >= stallTimeout+stallRejoinAfter && os.Getenv("BEAMDROP_NO_REJOIN") != "1" && !receiverGone.Load() {
					extraMu.Lock()
					all := append([]*webrtc.PeerConnection{}, pcs...)
					for _, pc := range extraPCs {
						all = append(all, pc)
					}
					extraMu.Unlock()
					rejoinAsNewSender(room, keyBytes, sendChunkSize, ws, all, "")
					return
				}
				if d >= stallHardTimeout {
					abort(fmt.Sprintf("no progress for %s despite reconnect attempts", stallHardTimeout))
					return
				}
			} else {
				stalledSince = time.Time{}
				restartKicked = false
			}
			last = cur
		}
	}()

	// Sender stats reporter: every statsInterval, push our perspective to the
	// signaling server so it shows up in `journalctl -u beamdrop`. Mirrors
	// what the browser sender already does.
	go func() {
		ticker := time.NewTicker(statsInterval)
		defer ticker.Stop()
		var lastBytes int64
		lastTime := time.Now()
		for {
			select {
			case <-abortSig:
				return
			case <-ticker.C:
			}
			if transferComplete.Load() {
				return
			}
			cur := bytesPushed.Load()
			now := time.Now()
			dt := now.Sub(lastTime).Seconds()
			bps := 0.0
			if dt > 0 {
				bps = float64(cur-lastBytes) / dt
			}
			lastBytes = cur
			lastTime = now
			states := make([]string, len(pcs))
			for i, pc := range pcs {
				if pc != nil {
					states[i] = pc.ConnectionState().String()
				} else {
					states[i] = "nil"
				}
			}
			payload, _ := json.Marshal(map[string]any{
				"type":     "stats",
				"role":     "sender",
				"bytes":    cur,
				"total":    totalBytes,
				"speed":    int64(bps),
				"pcStates": states,
			})
			_ = ws.writeRaw(payload)
		}
	}()

	// ===== Phase F: rate control on what actually arrives =====
	// Loss alone says nothing about congestion: a radio or VPN path drops a
	// steady few percent at any rate, and a loss-driven controller pins itself
	// to the floor there. What tells the two apart is whether the share of
	// chunks that arrive depends on the rate. So: raise the rate, and keep the
	// raise only if the delivered share held up (the extra bytes arrived);
	// when the share drops, lower the rate and keep that only if the share
	// recovers. Loss that does not move with the rate is left alone.
	//
	// Every chunk is judged once, 1 s after it was sent (ccLossWindowNear),
	// against the receiver's bitmap; a period is ~2.5 s at one rate.
	ccDebug := os.Getenv("BEAMDROP_DEBUG") == "1"
	ccFixed, _ := strconv.ParseFloat(os.Getenv("BEAMDROP_TEST_CC_MBPS"), 64) // test hook: pin the rate (MB/s)
	var ccLastLossPct atomic.Int64                                           // ambient packet loss x10 (permille), for the progress line
	type ccSent struct {
		seq uint32
		ms  int64
	}
	var (
		ccLogMu sync.Mutex
		ccLog   []ccSent // datagram sends not yet judged, oldest first
	)
	if cc.enabled {
		if ccFixed > 0 {
			cc.setRate(ccFixed * 1048576)
		}
		go func() {
			ticker := time.NewTicker(ccTickInterval)
			defer ticker.Stop()
			const (
				stMeasure = iota // no baseline yet: measure the delivered share at this rate
				stDown           // lowered the rate: did the share recover?
				stUp             // raised the rate: did the share hold?
				stHold           // at a rate that works; re-try upward when holdLeft runs out
			)
			stName := [...]string{"measure", "down", "up", "hold"}
			state := stMeasure
			var (
				baseRate, baseEff float64 // last rate whose sends arrived in proportion, and its share
				prevRate, prevEff float64 // stDown: the point we stepped down from
				goodEff           float64 // stDown: a share this good ends the descent at once
				step              = ccSlowStartGrowth
				holdLeft, fails   int
				winStart          int64 // ms; sends before this belong to the previous rate
				n, ok             int
				lastVer           int64 = -1
				stallTicks        int
			)
			newPeriod := func() {
				winStart = time.Now().UnixMilli() + ccSettleMS
				n, ok = 0, 0
			}
			setRate := func(r float64) {
				cc.setRate(r)
				newPeriod()
			}
			for {
				select {
				case <-abortSig:
					return
				case <-ticker.C:
				}
				if transferComplete.Load() {
					return
				}
				recvBitmapMu.Lock()
				rb := recvBitmap
				ver := recvBitmapVer
				drain := drainRate
				recvBitmapMu.Unlock()
				if rb == nil {
					continue
				}
				// Frozen bitmap = the receiver cannot even report (event loop
				// clogged, or the path is down). Judging against it would
				// read as total loss. Do what TCP does on a zero window: drop
				// once to just under its observed absorption so a backlog
				// shrinks, and only decay further if the silence drags on.
				if ver == lastVer {
					stallTicks++
					// On a lossy path the bitmap itself arrives late now and then
					// (it rides a reliable channel that has to retransmit), so
					// a second of silence means nothing there; wait for three.
					quietAt := 2
					if baseEff < 0.9 {
						quietAt = 6
					}
					if baseEff < 0.3 {
						quietAt = 10
					}
					if ccFixed == 0 && (stallTicks == quietAt || (stallTicks > 10 && stallTicks%4 == 0)) {
						before := cc.getRate()
						target := before * 0.5
						if drain > 0 {
							// drain is what arrived; on a lossy path the send
							// rate that feeds it is higher by the lost share.
							target = math.Max(drain*0.85/math.Max(baseEff, 0.1), ccMinRate)
						}
						if target < before {
							cc.setRate(target)
							if ccDebug {
								fmt.Fprintf(os.Stderr, "[cc] receiver quiet (no bitmap %.1fs, drain %.1f) rate %.1f -> %.1f MB/s\n",
									float64(stallTicks)*ccTickInterval.Seconds(), drain/1048576, before/1048576, cc.getRate()/1048576)
							}
						}
					}
					continue
				}
				lastVer = ver
				if stallTicks >= quietTicksReset {
					// Back from silence: what we knew about the path is stale.
					state, step, fails = stMeasure, ccSlowStartGrowth, 0
					newPeriod()
				}
				stallTicks = 0

				nowMS := time.Now().UnixMilli()
				ccLogMu.Lock()
				cut := 0
				for cut < len(ccLog) && ccLog[cut].ms <= nowMS-ccLossWindowNear {
					cut++
				}
				due := ccLog[:cut:cut]
				ccLog = ccLog[cut:]
				ccLogMu.Unlock()
				for _, s := range due {
					if s.ms < winStart {
						continue
					}
					n++
					if getBit(rb, int(s.seq)) {
						ok++
					}
				}
				winSec := float64(nowMS-ccLossWindowNear-winStart) / 1000
				eff := 0.0
				if n > 0 {
					eff = float64(ok) / float64(n)
				}
				// A raise that plainly went over the top is undone without
				// waiting out the period (over capacity, nearly every chunk
				// loses a packet, so the share collapses rather than dips).
				// "Plainly": at least 20 arrivals were due and under half came.
				early := state == stUp && ccFixed == 0 && float64(n)*baseEff >= 20 && eff < 0.5*baseEff
				if !early {
					if winSec < 1.0 {
						continue
					}
					if n < ccMinSample || (ok < 30 && winSec < 3.0) {
						if winSec >= 5.0 {
							newPeriod() // sender idle: nothing to judge
						}
						continue
					}
				}
				rate := cc.getRate()
				sent := float64(n) * float64(sendChunkSize) / math.Max(winSec, 0.5)
				limited := sent < 0.7*rate // pacing is not what limits the sender right now
				pktPerChunk := math.Max(1, float64(sendChunkSize+20)/1200)
				ccLastLossPct.Store(int64((1 - math.Pow(math.Max(eff, 1e-6), 1/pktPerChunk)) * 1000))
				wasState, pn, pok := state, n, ok
				// Sampling noise of the share (relative, 2 sigma, for a
				// comparison of two periods): few chunks on a lossy path
				// cannot resolve a 5% difference, many on a clean one can.
				noise := 1.0
				if ok > 0 {
					noise = 2 * math.Sqrt(2*(1-eff)/float64(ok))
				}
				switch {
				case ccFixed > 0:
					newPeriod()
				case state == stMeasure:
					if limited {
						rate = math.Max(sent, ccMinRate)
					}
					if baseEff > 0 && eff >= 0.7*baseEff {
						// Back from a silence and the path delivers the share
						// it did before: carry on from here.
						baseRate, baseEff = rate, (baseEff+eff)/2
						state, holdLeft, step = stHold, 1, 1.25
						newPeriod()
					} else if eff < 0.5 {
						// Half or more of the chunks are not arriving. Either
						// we are over capacity or the path is just that lossy;
						// one step down tells which.
						prevRate, prevEff, goodEff = rate, eff, 0.9
						state = stDown
						setRate(rate * 0.5)
					} else {
						baseRate, baseEff = rate, eff
						state = stUp
						setRate(rate * step)
					}
				case state == stUp:
					// Kept if at least half of the extra bytes arrived.
					// On a clean, well-sampled path, ask for nearly all of them.
					need := math.Max((1+0.5*(step-1))/step, math.Min(0.95, 1-noise))
					good := !early && eff >= baseEff*need
					if !limited && good {
						// Same share at both rates: two samples of one number.
						baseRate, baseEff, fails = rate, (baseEff+eff)/2, 0
						setRate(rate * step)
						break
					}
					if !limited && !early && winSec < 6 && eff >= baseEff*need*(1-noise) {
						continue // too close to call on this few chunks: keep counting
					}
					if !good {
						fails++
						if step > 1.25 {
							step = 1.25
						} else if n >= 400 {
							step = 1.1
						}
					}
					state = stHold
					holdLeft = 2
					if fails > 1 {
						holdLeft = min(2<<(fails-1), 16)
					}
					setRate(baseRate)
				case state == stHold:
					if !limited && eff < baseEff*(1-math.Max(0.12, 1.5*noise)) {
						prevRate, prevEff, goodEff = rate, eff, 0.9*baseEff
						state, fails = stDown, 0
						setRate(rate * 0.75)
						break
					}
					if !limited {
						baseEff = 0.85*baseEff + 0.15*eff
					}
					holdLeft--
					if holdLeft <= 0 && !limited {
						state = stUp
						setRate(rate * step)
					} else {
						newPeriod()
					}
				case state == stDown:
					switch {
					case ok == 0 && rate > ccMinRate*1.01:
						prevRate, prevEff = rate, 0
						setRate(rate * 0.5)
					case eff >= prevEff*1.25 && eff >= goodEff, rate <= ccMinRate*1.01:
						baseRate, baseEff = rate, eff
						state, holdLeft, step = stHold, 1, 1.25
						newPeriod()
					case eff >= prevEff*1.25:
						// Sending less delivered a larger share: we were over
						// capacity. Keep going down until it stops helping.
						prevRate, prevEff = rate, eff
						setRate(rate * 0.6)
					default:
						// No better at the lower rate: the loss does not
						// depend on how fast we send. Go back up and stay.
						baseRate, baseEff = prevRate, (prevEff+eff)/2
						state, holdLeft, step = stHold, 1, 1.25
						setRate(baseRate)
					}
				}
				if ccDebug {
					var queued uint64
					for _, dc := range dataDCs {
						queued += dc.BufferedAmount()
					}
					fmt.Fprintf(os.Stderr, "[cc] %s: rate %.2f sent %.2f MB/s, arrived %.0f%% (%d/%d, base %.0f%%, queued %dK) -> %s %.2f MB/s\n",
						stName[wasState], rate/1048576, sent/1048576, eff*100, pok, pn, baseEff*100, queued/1024, stName[state], cc.getRate()/1048576)
				}
			}
		}()
	}

	var reportProgress func()
	testDropPct, _ := strconv.Atoi(os.Getenv("BEAMDROP_TEST_DROP_PCT"))
	sendChunk := func(dc *webrtc.DataChannel, ch chan struct{}, seq uint32, plaintext []byte) error {
		ct := encryptChunk(aead, plaintext, seq, 0) // CLI send is single-file (fileIdx 0)
		out := make([]byte, seqHeaderBytes+len(ct))
		binary.BigEndian.PutUint32(out[:seqHeaderBytes], seq)
		copy(out[seqHeaderBytes:], ct)
		for dc.BufferedAmount() > bufferedHigh {
			if transferComplete.Load() {
				return nil
			}
			// A channel that died for good never drains; don't wait on it
			// forever (the chunk is picked up by the retransmit phase).
			if st := dc.ReadyState(); st == webrtc.DataChannelStateClosing || st == webrtc.DataChannelStateClosed {
				return io.ErrClosedPipe
			}
			select {
			case <-ch:
			case <-abortSig:
				return io.EOF
			case <-time.After(500 * time.Millisecond):
			}
		}
		// Test hook: BEAMDROP_TEST_DROP_PCT=N silently drops N% of the chunks
		// on the datagram channels (a lossy path without needing one).
		if testDropPct > 0 && cc.enabled && dc != retransmitDC && mrand.Intn(100) < testDropPct {
			// dropped
		} else if err := dc.Send(out); err != nil {
			return err
		}
		if int(seq) < len(sendTimes) {
			nowMS := time.Now().UnixMilli()
			atomic.StoreInt64(&sendTimes[seq], nowMS)
			if cc.enabled && dc != retransmitDC {
				ccLogMu.Lock()
				ccLog = append(ccLog, ccSent{seq, nowMS})
				ccLogMu.Unlock()
			}
		}
		bytesPushed.Add(int64(len(plaintext)))
		reportProgress()
		return nil
	}
	reportProgress = func() {
		now := time.Now()
		lastReportMu.Lock()
		shouldReport := now.Sub(lastReport) > 500*time.Millisecond
		var pushed, lastP int64
		var dt float64
		if shouldReport {
			pushed = bytesPushed.Load()
			lastP = lastPushed
			dt = now.Sub(lastReport).Seconds()
			lastReport = now
			lastPushed = pushed
		}
		lastReportMu.Unlock()
		if shouldReport {
			// True receiver-side progress comes from the receiver's bitmap;
			// bytesPushed counts every send including retransmits and can
			// run well past totalBytes during Phase 2.
			recvBitmapMu.Lock()
			rb := recvBitmap
			recvBitmapMu.Unlock()
			var ackedBytes int64
			var pct float64
			if rb != nil {
				acked := int64(countSetBits(rb))
				ackedBytes = acked * sendChunkSize
				if ackedBytes > totalBytes {
					ackedBytes = totalBytes
				}
				if totalBytes > 0 {
					pct = float64(ackedBytes) / float64(totalBytes) * 100
				} else {
					pct = 100
				}
			} else {
				ackedBytes = pushed
				if ackedBytes > totalBytes {
					ackedBytes = totalBytes
				}
				if totalBytes > 0 {
					pct = float64(ackedBytes) / float64(totalBytes) * 100
				} else {
					pct = 100
				}
			}
			rate := float64(pushed-lastP) / dt / 1024 / 1024
			extra := ""
			if cc.enabled {
				// Only show the pacing rate while it is actually the
				// constraint - past ~64MB/s it has grown out of the way and
				// the number would just race upward meaninglessly.
				if r := cc.getRate(); r < 64*1048576 {
					extra += fmt.Sprintf("  cc %.1f", r/1048576)
				}
				if lp := ccLastLossPct.Load(); lp >= 10 { // ≥1.0%
					extra += fmt.Sprintf(" loss %.1f%%", float64(lp)/10)
				}
			}
			if pushed > totalBytes {
				extra += fmt.Sprintf("  pushed %s", formatBytes(pushed))
			}
			fmt.Printf("\r  %s %5.1f%%  %s/%s  %.1f MB/s%s\x1b[K",
				progressBar(pct, 30), pct, formatBytes(ackedBytes), formatBytes(totalBytes), rate, extra)
		}
	}

	type chunkData struct {
		seq uint32
		pt  []byte
	}

	// Phase 1: producer reads file sequentially (so we can compute fileHash
	// on the fly), dispatches chunks to a fan-out channel that the workers
	// consume. Resume-bitmap-acked chunks are skipped (not enqueued, but
	// they are still hashed so the final fileHash covers the whole file).
	chunks := make(chan chunkData, 64)
	var producerErr atomic.Value
	var fileHash atomic.Value

	go func() {
		defer close(chunks)
		f, err := os.Open(path)
		if err != nil {
			producerErr.Store(err)
			return
		}
		defer f.Close()
		hasher := sha256.New()
		buf := make([]byte, sendChunkSize)
		seq := uint32(0)
		for {
			if transferComplete.Load() {
				break
			}
			select {
			case <-abortSig:
				return
			default:
			}
			n, rerr := io.ReadFull(f, buf)
			if n > 0 {
				hasher.Write(buf[:n])
				if !getBit(resumeBitmap, int(seq)) {
					ptCopy := make([]byte, n)
					copy(ptCopy, buf[:n])
					select {
					case chunks <- chunkData{seq: seq, pt: ptCopy}:
					case <-abortSig:
						return
					}
				}
				seq++
			}
			if rerr == io.EOF {
				break
			}
			if rerr == io.ErrUnexpectedEOF {
				break
			}
			if rerr != nil {
				producerErr.Store(rerr)
				return
			}
		}
		fileHash.Store(hex.EncodeToString(hasher.Sum(nil)))
	}()

	sentBitmap := newBitmap(expectedChunks)
	var sentMu sync.Mutex

	// In --relay (reliable+TCP/TLS) mode, pion's BufferedAmount() doesn't
	// reflect the underlying TCP/TURN/recv-side queue depth, so the
	// bufferedHigh-based throttle in sendChunk fires almost never and the
	// 4 workers dump megabytes into downstream buffers in seconds (which
	// then triggers carrier congestion, the 'starts fast, dies fast'
	// cellular pattern). Bound it with a bitmap-derived window - same
	// idea as TCP's send window. Only enable on relay; on direct UDP path
	// pion's SCTP-level bufferedAmount throttle in sendChunk is sufficient.
	waitInflight := func(seq uint32) {
		if !fl.relay {
			return
		}
		for {
			if transferComplete.Load() {
				return
			}
			recvBitmapMu.Lock()
			rb := recvBitmap
			recvBitmapMu.Unlock()
			ackedCount := 0
			if rb != nil {
				ackedCount = countSetBits(rb)
			}
			if int(seq)-ackedCount < relayInflightWindow {
				return
			}
			select {
			case <-abortSig:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	// Test hook: BEAMDROP_TEST_ICERESTART=1 forces an ICE restart on every
	// PC 3s into the transfer, to exercise the renegotiation path without
	// physically changing networks.
	// Test hook: BEAMDROP_TEST_REJOIN=N leaves and rejoins as a new sender N
	// seconds into the transfer (once), as the stall watchdog would.
	if n, _ := strconv.Atoi(os.Getenv("BEAMDROP_TEST_REJOIN")); n > 0 && (ho == nil || !ho.rejoin) {
		go func() {
			time.Sleep(time.Duration(n) * time.Second)
			rejoinAsNewSender(room, keyBytes, sendChunkSize, ws, pcs, "")
		}()
	}
	if os.Getenv("BEAMDROP_TEST_ICERESTART") == "1" {
		go func() {
			time.Sleep(3 * time.Second)
			fmt.Fprintln(os.Stderr, "[test] forcing ICE restart on all PCs")
			for i := 0; i < effectivePCs; i++ {
				everConnected[i].Store(true)
				select {
				case iceRestartReq <- i:
				default:
				}
			}
		}()
	}

	if wtSrv != nil {
		go func() { // an abort must unblock stream writes
			<-abortSig
			wtSrv.close()
		}()
	}
	for {
		if wt != nil {
			err := wt.send(
				func() (uint32, []byte, bool) { cd, ok := <-chunks; return cd.seq, cd.pt, ok },
				func(seq uint32, pt []byte) []byte { return encryptChunk(aead, pt, seq, 0) },
				func(n int) { bytesPushed.Add(int64(n)); reportProgress() },
				transferComplete.Load)
			if err != nil && !transferComplete.Load() {
				// The workers below take over on the data channels; whatever
				// was in flight is re-sent by the retransmit phase.
				fmt.Fprintf(os.Stderr, "\nWebTransport session lost - continuing over the data channels\n")
				dbgf("[wt] %v\n", err)
			}
		}

		var wg sync.WaitGroup
		for i := 0; i < len(dataDCs); i++ {
			wg.Add(1)
			idx := i
			go func() {
				defer wg.Done()
				dc := dataDCs[idx]
				ch := bufLow[idx]
				for cd := range chunks {
					if transferComplete.Load() {
						return
					}
					waitInflight(cd.seq)
					cc.consume(len(cd.pt), abortSig) // Phase F pacing (no-op on relay)
					if err := sendChunk(dc, ch, cd.seq, cd.pt); err != nil {
						return
					}
					sentMu.Lock()
					setBit(sentBitmap, int(cd.seq))
					sentMu.Unlock()
					if wt == nil && wtLate.Load() != nil {
						return // the WebTransport path came up: hand over
					}
				}
			}()
		}
		wg.Wait()
		if late := wtLate.Load(); wt == nil && late != nil && !transferComplete.Load() {
			wt = late
			fmt.Fprintf(os.Stderr, "\nReceiver allowed local network access - switching to WebTransport\n")
			continue
		}
		break
	}

	if v := producerErr.Load(); v != nil {
		die(fmt.Errorf("read file: %w", v.(error)))
	}

	// If watchdog or anything else fired the abort, bail loudly. Sending a
	// final "abort" on the control DC tells the receiver it can stop waiting.
	select {
	case <-abortSig:
		reason, _ := abortReason.Load().(string)
		if reason == "" {
			reason = "unknown"
		}
		fmt.Fprintln(os.Stderr)
		ab, _ := json.Marshal(map[string]any{"type": "abort", "reason": reason})
		_ = controlDC.SendText(string(ab))
		die(fmt.Errorf("transfer aborted: %s (try again - if it keeps happening, check WiFi or use a wired connection)", reason))
	default:
	}

	// Phase 1 done - tell receiver and include fileHash for end-to-end verify.
	finalHash, _ := fileHash.Load().(string)
	doneMsg := map[string]any{"type": "done"}
	if finalHash != "" {
		doneMsg["fileHash"] = finalHash
	}
	doneJSON, _ := json.Marshal(doneMsg)
	_ = controlDC.SendText(string(doneJSON))

	// WebTransport: everything is written, but the receiver is still
	// draining its QUIC buffers. Let its bitmap catch up before Phase 2
	// decides those chunks are missing and re-sends them the slow way.
	if wt.alive() {
		last, lastChange := -1, time.Now()
		for wt.alive() && !transferComplete.Load() && !receiverGone.Load() && time.Since(lastChange) < 3*time.Second {
			time.Sleep(50 * time.Millisecond)
			recvBitmapMu.Lock()
			n := lastAckCount
			recvBitmapMu.Unlock()
			if n != last {
				last, lastChange = n, time.Now()
			}
		}
	}

	// Phase 2: bitmap-driven retransmit.
	//
	// We retransmit in *small* batches (retransmitBatchLimit chunks per pass)
	// so the receiver can drain its decrypt+store queue and refresh its
	// bitmap between passes. Otherwise - observed in v0.2.0 - the sender
	// floods the receiver with all "missing" chunks, the bitmap stays stale
	// for seconds, and the next pass repeats almost the same set, ballooning
	// total bytes pushed to many multiples of the file size.
	//
	// Pass termination rules:
	//   - We give up after maxRetransmitPasses passes without any gain. (It
	//     used to be 60 passes in total, which ended a 15%-loss transfer that
	//     was still gaining ~180 chunks every pass.)
	//   - We also give up after stagnantPassThreshold consecutive passes
	//     where the receiver's bitmap shows zero progress (so we don't
	//     hammer a permanently-broken DC for minutes).
	// Adaptive interval + batch size: when the receiver's bitmap doesn't
	// advance much between passes (delivery ratio < 10%), exponentially
	// back off the wait time and shrink the batch - classic congestion
	// avoidance, mirrors what TCP does on RTO. When the receiver catches
	// up (delivery ratio > 50%), reset to base. This stops the retransmit
	// storm where, on lossy links, our own resends compound the loss and
	// fight SCTP's congestion control instead of working with it.
	pass := 0
	stagnant := 0
	prevReceivedBits := 0
	prevAttempted := 0
	prevPaced := false
	curInterval := retransmitInterval
	curBatchLimit := retransmitBatchLimit
	var goneSince time.Time
	progressPass := 0 // the last pass before which the receiver had gained chunks
	for pass-progressPass < maxRetransmitPasses && !transferComplete.Load() {
		select {
		case err := <-wsErr:
			die(err)
		case <-abortSig:
			reason, _ := abortReason.Load().(string)
			ab, _ := json.Marshal(map[string]any{"type": "abort", "reason": reason})
			_ = controlDC.SendText(string(ab))
			die(fmt.Errorf("transfer aborted during retransmit: %s", reason))
		case <-time.After(curInterval):
		}
		if transferComplete.Load() {
			break
		}
		if receiverGone.Load() {
			// Retransmitting into a room with no receiver only burns the
			// stagnation budget (~1 min) and then dies — too short for
			// someone who is installing the CLI to take over. Idle here
			// instead; a new receiver re-executes us before this returns.
			if goneSince.IsZero() {
				goneSince = time.Now()
			}
			if time.Since(goneSince) > stallHardTimeout {
				die(fmt.Errorf("the receiver left and no receiver joined within %s", stallHardTimeout))
			}
			continue
		}
		recvBitmapMu.Lock()
		bm := recvBitmap
		recvBitmapMu.Unlock()
		if bm == nil {
			continue
		}
		curReceivedBits := countSetBits(bm)

		// Adjust pacing based on the last pass's effective delivery ratio.
		// (Not for paced resends: the congestion control does the pacing,
		// and the tail of each batch is legitimately not reported yet.)
		if prevAttempted > 0 && !prevPaced {
			landed := curReceivedBits - prevReceivedBits
			if landed < 0 {
				landed = 0
			}
			ratio := float64(landed) / float64(prevAttempted)
			if ratio < 0.1 {
				// Almost nothing landed - back off.
				curInterval *= 2
				if curInterval > maxRetransmitInterval {
					curInterval = maxRetransmitInterval
				}
				curBatchLimit = curBatchLimit / 2
				if curBatchLimit < retransmitBatchMin {
					curBatchLimit = retransmitBatchMin
				}
			} else if ratio > 0.5 {
				// Receiver is keeping up - return to base pacing.
				curInterval = retransmitInterval
				curBatchLimit = retransmitBatchLimit
			}
		}

		// Datagram mode (cc.enabled): the resends go out on the same
		// unreliable channels as the first pass, paced by the same congestion
		// control. They used to go down the single reliable "retransmit"
		// channel, whose SCTP congestion control collapses on a lossy path:
		// measured over a phone's VPN, 12.6% of a 5.9GB file took 6 of the
		// 15 minutes at ~2.5 MB/s while the first pass ran at ~10.
		// A chunk re-sent moments ago is not in the bitmap yet; leave it
		// alone until the receiver had time to report it.
		// The last few hundred chunks go down the reliable channel after
		// all: it never loses one, so the tail does not take a dozen
		// ever-smaller rounds, and the volume is too small to matter.
		paced := cc.enabled && os.Getenv("BEAMDROP_RETRANSMIT_RELIABLE") != "1" &&
			expectedChunks-curReceivedBits > retransmitReliableTail
		nowMS := time.Now().UnixMilli()
		inFlight := 0
		var missing []uint32
		for s := 0; s < expectedChunks; s++ {
			if !getBit(bm, s) {
				if paced && nowMS-atomic.LoadInt64(&sendTimes[s]) < retransmitGraceMS {
					inFlight++
					continue
				}
				missing = append(missing, uint32(s))
				if len(missing) >= curBatchLimit {
					break
				}
			}
		}
		if len(missing) == 0 && inFlight > 0 {
			continue // everything outstanding is still on its way
		}
		if len(missing) == 0 {
			prevAttempted = 0
			prevReceivedBits = curReceivedBits
			continue
		}
		// Stagnation tracking.
		if curReceivedBits <= prevReceivedBits {
			stagnant++
			if stagnant >= stagnantPassThreshold {
				ab, _ := json.Marshal(map[string]any{"type": "abort", "reason": "no receiver progress for too many retransmit passes"})
				_ = controlDC.SendText(string(ab))
				die(fmt.Errorf("retransmit stagnated: receiver stopped acknowledging (%d/%d chunks). The receiver may have run out of disk space or crashed - check its terminal/screen", curReceivedBits, expectedChunks))
			}
		} else {
			stagnant = 0
			progressPass = pass
		}
		prevReceivedBits = curReceivedBits
		prevAttempted = len(missing)
		prevPaced = paced
		pass++
		fmt.Printf("\n  retransmit pass %d: %d missing (rcv has %d/%d, batch=%d, wait=%s)\n",
			pass, len(missing), curReceivedBits, expectedChunks, curBatchLimit, curInterval)
		f, err := os.Open(path)
		if err != nil {
			die(fmt.Errorf("reopen for retransmit: %w", err))
		}
		for i, s := range missing {
			if transferComplete.Load() {
				break
			}
			offset := int64(s) * sendChunkSize
			size := sendChunkSize
			if offset+size > totalBytes {
				size = totalBytes - offset
			}
			if size <= 0 {
				continue
			}
			pt := make([]byte, size)
			if _, err := f.ReadAt(pt, offset); err != nil && err != io.EOF {
				f.Close()
				die(fmt.Errorf("readat seq=%d: %w", s, err))
			}
			// Send retransmits through the dedicated reliable DC. SCTP's
			// own retransmit handles wire loss; we don't need to re-queue
			// from this end, just push once and trust the lower layer.
			if paced {
				cc.consume(len(pt), abortSig)
				k := i % len(dataDCs)
				if err := sendChunk(dataDCs[k], bufLow[k], s, pt); err != nil {
					break
				}
				continue
			}
			if err := sendChunk(retransmitDC, retransmitBufLow, s, pt); err != nil {
				break
			}
		}
		f.Close()
	}

	// Drain remaining DC buffers so the wire delivery completes. Include
	// the retransmit DC - its reliable mode means lingering bytes are
	// still being acked by SCTP and we want them to land before exit.
	drainStart := time.Now()
	for {
		any := false
		for _, dc := range dataDCs {
			if dc.BufferedAmount() > 0 {
				any = true
				break
			}
		}
		if !any && retransmitDC.BufferedAmount() > 0 {
			any = true
		}
		if !any || time.Since(drainStart) > 10*time.Second {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if !transferComplete.Load() {
		select {
		case <-time.After(15 * time.Second):
		}
	}
	if !transferComplete.Load() {
		fmt.Fprintln(os.Stderr)
		die(fmt.Errorf("retransmit limit reached or timeout - receiver did not confirm completion"))
	}

	// Land the progress bar on 100% before printing Done - without this,
	// the bar can be stuck at e.g. 99.1% if the last sendChunk update
	// happened just before the receiver's "complete" landed.
	fmt.Printf("\r  %s 100.0%%  %s/%s                                              \n",
		progressBar(100, 30), formatBytes(totalBytes), formatBytes(totalBytes))

	elapsed := time.Since(sendStart)
	pushed := bytesPushed.Load()
	rate := float64(totalBytes) / elapsed.Seconds() / 1024 / 1024
	fmt.Printf("Done: %s in %s (%.1f MB/s, pushed %s incl. retransmits)\n",
		formatBytes(totalBytes), elapsed.Round(time.Millisecond), rate, formatBytes(pushed))
}

// ============================================================================
// Receiver
// ============================================================================

func runRecv(args []string) {
	checkForUpdate()
	fl := parseFlags(args)
	if len(fl.pos) < 1 {
		die(fmt.Errorf("usage: beamdrop recv <url-or-room>"))
	}
	server := fl.server
	target := fl.pos[0]

	st, err := parseShareTarget(target, server)
	if err != nil {
		die(err)
	}
	if st.server != "" {
		server = st.server
	}
	room := st.room
	if room == "" {
		die(fmt.Errorf("could not parse room id from %q", target))
	}
	if st.keyB64 == "" {
		die(fmt.Errorf("share target is missing the encryption key (#k=KEY). Ask the sender for the full URL printed by 'beamdrop send'."))
	}
	keyBytes, err := b64URL.DecodeString(st.keyB64)
	if err != nil {
		die(fmt.Errorf("decode key: %w", err))
	}
	if len(keyBytes) != 32 {
		die(fmt.Errorf("key must be 256 bits, got %d", len(keyBytes)*8))
	}
	aead, err := newAEAD(keyBytes)
	if err != nil {
		die(err)
	}

	iceServers, err := fetchICE(server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warn: fetchICE failed: %v\n", err)
		iceServers = []webrtc.ICEServer{{URLs: []string{"stun:stun.l.google.com:19302"}}}
	}
	relayOn := fl.relay || st.relay
	pcConfig := webrtc.Configuration{ICEServers: iceServers}
	pcAPI := newDirectAPI()
	if relayOn {
		filtered := filterRelayTLS(iceServers)
		if len(filtered) == 0 {
			die(fmt.Errorf("relay requested but no TLS:443 TURN URL available from %s/api/turn", server))
		}
		pcConfig.ICEServers = filtered
		pcConfig.ICETransportPolicy = webrtc.ICETransportPolicyRelay
		pcAPI = newRelayAPI() // pion v4 needs TCP NetworkTypes for turns: candidates
		fmt.Println("Relay mode: forcing all traffic through TURN over TLS:443")
	}

	ws, err := dialSignaling(server, room, newPeerToken())
	if err != nil {
		die(fmt.Errorf("dial signaling: %w", err))
	}
	defer ws.close()

	pcs := make([]*webrtc.PeerConnection, numPCs)
	var pcsMu sync.Mutex
	var remotePeerID atomic.Value
	var senderGen atomic.Int64 // bumped when a different sender takes over the room
	defer func() {
		pcsMu.Lock()
		defer pcsMu.Unlock()
		for _, pc := range pcs {
			if pc != nil {
				_ = pc.Close()
			}
		}
	}()

	var (
		stMu          sync.Mutex
		gotMeta       bool
		metaName      string
		metaSize      int64
		metaChunkSize int64
		metaChunks    int
		metaFileHash  string
		outFile       *os.File
		recvBitmap    []byte
		receivedCount int
		receivedBytes int64
		startT        time.Time
		finished      bool
		lastReport    time.Time
		lastReceived  int64
		expectedHash  string
		// Batch (multi-file) state
		currentFileIdx = -1
		fileCount      = 1
		// Bandwidth probe (Phase E) state
		probeActive bool
		probeBytes  int64
		probeT0     time.Time
		probeTLast  time.Time
	)
	// Pending frames hold CIPHERTEXT: decrypting needs the fileIdx from meta
	// (it's part of the IV), which isn't known before meta arrives.
	type pendingChunk struct {
		seq uint32
		ct  []byte
	}
	var pending []pendingChunk

	transferDone := make(chan error, 1)
	var controlDC atomic.Value

	storeChunk := func(seq uint32, pt []byte) bool {
		if outFile == nil || recvBitmap == nil {
			return false
		}
		if int(seq) >= metaChunks {
			return false
		}
		if getBit(recvBitmap, int(seq)) {
			return false
		}
		offset := int64(seq) * metaChunkSize
		if _, err := outFile.WriteAt(pt, offset); err != nil {
			// A write failure (disk full, permissions, I/O error) must be
			// LOUD: swallowing it leaves the bitmap bit unset, the sender
			// retransmits the chunk forever, and the transfer "stalls at
			// 100%" with no error anywhere. Observed with a 10.8GB file.
			select {
			case transferDone <- fmt.Errorf("write failed at %s (disk full?): %w", formatBytes(offset), err):
			default:
			}
			return false
		}
		setBit(recvBitmap, int(seq))
		receivedCount++
		receivedBytes += int64(len(pt))
		return true
	}

	// bitmapVersion orders bitmap reports; shared by the periodic reporter
	// and the final report in finishIfComplete (both run under stMu).
	var bitmapVersion int64
	routeShown := false

	finishIfComplete := func() {
		if finished || !gotMeta || outFile == nil {
			return
		}
		if receivedCount < metaChunks {
			return
		}
		finished = true
		// Report the full bitmap NOW. The periodic reporter stops once we
		// are finished and "complete" is only sent after the SHA-256 pass
		// (seconds on a big file); until then the sender held a bitmap up
		// to 200ms stale, saw the last few dozen chunks as missing and ran
		// pointless retransmit passes - or gave up with "stagnated".
		if dc, ok := controlDC.Load().(*webrtc.DataChannel); ok && dc != nil {
			bitmapVersion++
			final, _ := json.Marshal(map[string]any{
				"type":     "bitmap",
				"version":  bitmapVersion,
				"received": receivedCount,
				"data":     b64URL.EncodeToString(recvBitmap),
				"fileIdx":  currentFileIdx,
			})
			_ = dc.SendText(string(final))
		}
		_ = outFile.Sync()
		_ = outFile.Close()
		outFile = nil

		// Land the progress bar on 100% - the per-chunk Printf is throttled
		// to 500ms and may have last drawn at e.g. 94% when the final batch
		// of chunks landed in one tick.
		fmt.Printf("\r  %s 100.0%%  %s/%s                                              \n",
			progressBar(100, 30), formatBytes(metaSize), formatBytes(metaSize))

		partPath := metaName + ".part"
		verifyMsg := ""
		if expectedHash != "" {
			fmt.Printf("Verifying SHA-256...\n")
			got, herr := hashFileFull(partPath)
			if herr != nil {
				fmt.Fprintf(os.Stderr, "warn: hash %s: %v\n", partPath, herr)
			} else if got != expectedHash {
				select {
				case transferDone <- fmt.Errorf("checksum mismatch: expected %s, got %s - partial kept at %s",
					shortHash(expectedHash), shortHash(got), partPath):
				default:
				}
				return
			} else {
				verifyMsg = " (SHA-256 verified)"
			}
		}

		_ = os.Remove(metaName)
		if err := os.Rename(partPath, metaName); err != nil {
			fmt.Fprintf(os.Stderr, "warn: rename %s -> %s: %v\n", partPath, metaName, err)
		}
		elapsed := time.Since(startT)
		rate := float64(metaSize) / elapsed.Seconds() / 1024 / 1024
		fmt.Printf("Done: %s in %s (%.1f MB/s, E2E decrypted)%s\n",
			formatBytes(metaSize), elapsed.Round(time.Millisecond), rate, verifyMsg)
		savedPath, _ := filepath.Abs(metaName)
		if savedPath != "" {
			fmt.Printf("Saved: %s\n", savedPath)
		}
		if dc, ok := controlDC.Load().(*webrtc.DataChannel); ok && dc != nil {
			ack, _ := json.Marshal(map[string]any{"type": "complete", "fileIdx": currentFileIdx})
			_ = dc.SendText(string(ack))
		}
		if currentFileIdx < fileCount-1 {
			// More batch files coming - stay alive and wait for the next meta.
			fmt.Printf("File %d/%d received, waiting for next...\n", currentFileIdx+1, fileCount)
			return
		}
		// Launched from a link: the window was opened for us and the user
		// never chose a folder - show them where the file went.
		if holdWindow && savedPath != "" && os.Getenv("BEAMDROP_NO_REVEAL") != "1" {
			revealFile(savedPath)
		}
		select {
		case transferDone <- nil:
		default:
		}
	}

	// On meta arrival, look for a matching .part to resume from. If the
	// first 4KB hash matches, populate recvBitmap and offset the file
	// pointer so already-have chunks aren't re-written.
	scanResume := func(prefixHash string) (alreadyHave int, bm []byte) {
		if prefixHash == "" {
			return 0, nil
		}
		partPath := metaName + ".part"
		st, err := os.Stat(partPath)
		if err != nil || st.Size() == 0 || st.Size() > metaSize {
			return 0, nil
		}
		f, err := os.Open(partPath)
		if err != nil {
			return 0, nil
		}
		defer f.Close()
		hashBuf := make([]byte, prefixHashSize)
		n, _ := io.ReadFull(f, hashBuf)
		got := sha256.Sum256(hashBuf[:n])
		if hex.EncodeToString(got[:]) != prefixHash {
			return 0, nil
		}
		// Prefix matches. Assume contiguous chunks 0..K-1 are valid where
		// K = floor(partSize / chunkSize). The trailing partial chunk (if
		// any) is discarded - it's safer to re-receive than to half-trust.
		fullChunks := int(st.Size() / metaChunkSize)
		if fullChunks > metaChunks {
			fullChunks = metaChunks
		}
		bm = newBitmap(metaChunks)
		for i := 0; i < fullChunks; i++ {
			setBit(bm, i)
		}
		return fullChunks, bm
	}

	onControlMessage := func(msg webrtc.DataChannelMessage) {
		if !msg.IsString {
			return
		}
		var m struct {
			Type            string `json:"type"`
			Name            string `json:"name"`
			Size            int64  `json:"size"`
			Mime            string `json:"mime"`
			ChunkSize       int64  `json:"chunkSize"`
			TotalChunks     int    `json:"totalChunks"`
			ProtocolVersion int    `json:"protocolVersion"`
			Reason          string `json:"reason"`
			PrefixHash      string `json:"prefixHash"`
			FileHash        string `json:"fileHash"`
			FileIdx         int    `json:"fileIdx"`
			FileCount       int    `json:"fileCount"`
			Path            string `json:"path"`
		}
		if err := json.Unmarshal(msg.Data, &m); err != nil {
			return
		}
		switch m.Type {
		case "meta":
			stMu.Lock()
			defer stMu.Unlock()
			mCount := m.FileCount
			if mCount == 0 {
				mCount = 1
			}
			dupChunk := m.ChunkSize
			if dupChunk == 0 {
				dupChunk = chunkSize
			}
			dupName := m.Name
			if m.Path != "" && filepath.IsLocal(filepath.FromSlash(m.Path)) {
				dupName = filepath.FromSlash(m.Path)
			}
			if gotMeta && m.FileIdx == currentFileIdx && (dupName != metaName || m.Size != metaSize || dupChunk != metaChunkSize) {
				// Same slot, different file (a replacement sender picked
				// something else): what we hold is useless - start over.
				fmt.Printf("\nSender now offers a different file - starting over.\n")
				if outFile != nil {
					_ = outFile.Close()
					outFile = nil
				}
				if !finished {
					_ = os.Remove(metaName + ".part")
				}
			} else if gotMeta && m.FileIdx == currentFileIdx {
				// Duplicate meta (sender restarted after a reconnect, or a
				// new sender took over the same file): answer with our
				// CURRENT bitmap so it skips chunks we already hold.
				if dc, ok := controlDC.Load().(*webrtc.DataChannel); ok && dc != nil && recvBitmap != nil {
					resume, _ := json.Marshal(map[string]any{
						"type":    "resume",
						"data":    b64URL.EncodeToString(recvBitmap),
						"caps":    map[string]int{"probe": 1, "batch": 1},
						"fileIdx": currentFileIdx,
					})
					_ = dc.SendText(string(resume))
				}
				return
			}
			if gotMeta {
				// Next file of a batch: reset per-file state. Stragglers from
				// the previous file were dropped by the finished/outFile guards.
				if outFile != nil {
					_ = outFile.Close()
					outFile = nil
				}
				finished = false
				pending = nil
				expectedHash = ""
				lastReceived = 0
			}
			currentFileIdx = m.FileIdx
			fileCount = mCount
			metaName = m.Name
			// Folder transfers carry a relative path; only honor it when it
			// can't escape the working directory (no "..", not absolute).
			if m.Path != "" && filepath.IsLocal(filepath.FromSlash(m.Path)) {
				metaName = filepath.FromSlash(m.Path)
				if dir := filepath.Dir(metaName); dir != "." {
					_ = os.MkdirAll(dir, 0o755)
				}
			}
			metaSize = m.Size
			metaChunkSize = m.ChunkSize
			if metaChunkSize == 0 {
				metaChunkSize = chunkSize
			}
			metaChunks = m.TotalChunks
			if metaChunks == 0 {
				if metaChunkSize > 0 {
					metaChunks = int((metaSize + metaChunkSize - 1) / metaChunkSize)
				}
				if metaChunks == 0 {
					metaChunks = 1
				}
			}
			metaFileHash = m.PrefixHash
			_ = metaFileHash // silence unused (we stash prefix hash separately below)

			// Fail in one second, not after ten gigabytes: check free space
			// up front (the mid-transfer write-error path still covers races).
			if free := diskFree("."); free >= 0 && m.Size > 0 && free < m.Size+64*1024*1024 {
				select {
				case transferDone <- fmt.Errorf("not enough disk space: need %s, only %s free",
					formatBytes(m.Size), formatBytes(free)):
				default:
				}
				return // deferred stMu.Unlock runs
			}

			alreadyHave, resumeBm := scanResume(m.PrefixHash)
			partPath := metaName + ".part"
			var f *os.File
			var ferr error
			if alreadyHave > 0 {
				f, ferr = os.OpenFile(partPath, os.O_RDWR, 0644)
			} else {
				_ = os.Remove(partPath) // start fresh
				f, ferr = os.Create(partPath)
			}
			if ferr != nil {
				select {
				case transferDone <- ferr:
				default:
				}
				return
			}
			outFile = f
			recvBitmap = resumeBm
			if recvBitmap == nil {
				recvBitmap = newBitmap(metaChunks)
			}
			receivedCount = alreadyHave
			receivedBytes = int64(alreadyHave) * metaChunkSize
			if receivedBytes > metaSize {
				receivedBytes = metaSize
			}
			expectedHash = ""
			startT = time.Now()
			lastReport = startT
			gotMeta = true

			batchLabel := ""
			if fileCount > 1 {
				batchLabel = fmt.Sprintf(" [file %d/%d]", currentFileIdx+1, fileCount)
			}
			if alreadyHave > 0 {
				fmt.Printf("Resuming %q (%d/%d chunks already on disk)%s\n", metaName, alreadyHave, metaChunks, batchLabel)
			} else {
				fmt.Printf("Receiving %q (%s, %d chunks, v%d)%s\n", metaName, formatBytes(metaSize), metaChunks, m.ProtocolVersion, batchLabel)
				if !routeShown {
					routeShown = true
					pcsMu.Lock()
					r := describeRoute(pcs)
					pcsMu.Unlock()
					if r != "" {
						fmt.Println(r)
					}
				}
			}

			// Send "resume" with our current bitmap so the sender can skip
			// already-have seqs in Phase 1. Always send (even when fresh,
			// empty bitmap) so the sender doesn't have to wait the full
			// resume-wait timeout. caps advertises probe/batch support.
			if dc, ok := controlDC.Load().(*webrtc.DataChannel); ok && dc != nil {
				resume, _ := json.Marshal(map[string]any{
					"type":    "resume",
					"data":    b64URL.EncodeToString(recvBitmap),
					"caps":    map[string]int{"probe": 1, "batch": 1},
					"fileIdx": currentFileIdx,
				})
				_ = dc.SendText(string(resume))
			}

			for _, p := range pending {
				if pt, derr := decryptChunk(aead, p.ct, p.seq, uint32(currentFileIdx)); derr == nil {
					storeChunk(p.seq, pt)
				}
			}
			pending = nil
			finishIfComplete()
		case "done":
			stMu.Lock()
			if !finished && m.FileIdx == currentFileIdx {
				expectedHash = m.FileHash
			}
			finishIfComplete()
			stMu.Unlock()
		case "probe-start":
			stMu.Lock()
			probeActive = true
			probeBytes = 0
			probeT0 = time.Time{}
			probeTLast = time.Time{}
			stMu.Unlock()
		case "probe-end":
			// Data DCs are unordered relative to control - give in-flight
			// probe frames a moment to land before reporting.
			go func() {
				time.Sleep(150 * time.Millisecond)
				stMu.Lock()
				bytesGot := probeBytes
				var durMs int64
				if !probeT0.IsZero() && !probeTLast.IsZero() {
					durMs = probeTLast.Sub(probeT0).Milliseconds()
				}
				probeActive = false
				stMu.Unlock()
				if dc, ok := controlDC.Load().(*webrtc.DataChannel); ok && dc != nil {
					res, _ := json.Marshal(map[string]any{
						"type":          "probe-result",
						"bytesReceived": bytesGot,
						"durationMs":    durMs,
					})
					_ = dc.SendText(string(res))
				}
			}()
		case "abort":
			select {
			case transferDone <- fmt.Errorf("sender aborted: %s", m.Reason):
			default:
			}
		}
	}

	onDataMessage := func(msg webrtc.DataChannelMessage) {
		if msg.IsString {
			onControlMessage(msg)
			return
		}
		if len(msg.Data) < seqHeaderBytes {
			return
		}
		seq := binary.BigEndian.Uint32(msg.Data[:seqHeaderBytes])
		ct := msg.Data[seqHeaderBytes:]
		// Bandwidth-probe dummies: count bytes, never decrypt or store.
		if seq >= probeSeqBase {
			stMu.Lock()
			if probeActive {
				now := time.Now()
				if probeT0.IsZero() {
					probeT0 = now
				}
				probeTLast = now
				probeBytes += int64(len(msg.Data))
			}
			stMu.Unlock()
			return
		}
		stMu.Lock()
		if !gotMeta {
			ctCopy := append([]byte(nil), ct...)
			pending = append(pending, pendingChunk{seq: seq, ct: ctCopy})
			stMu.Unlock()
			return
		}
		fIdx := uint32(currentFileIdx)
		stMu.Unlock()
		pt, err := decryptChunk(aead, ct, seq, fIdx)
		if err != nil {
			return
		}
		stMu.Lock()
		defer stMu.Unlock()
		if !storeChunk(seq, pt) {
			return
		}
		now := time.Now()
		if now.Sub(lastReport) > 500*time.Millisecond {
			dt := now.Sub(lastReport).Seconds()
			rate := float64(receivedBytes-lastReceived) / dt / 1024 / 1024
			pct := float64(receivedBytes) / float64(metaSize) * 100
			if metaSize == 0 {
				pct = 100
			}
			fmt.Printf("\r  %s %5.1f%%  %s/%s  %.1f MB/s   ",
				progressBar(pct, 30), pct, formatBytes(receivedBytes), formatBytes(metaSize), rate)
			lastReport = now
			lastReceived = receivedBytes
		}
		finishIfComplete()
	}

	getOrCreatePc := func(idx int) (*webrtc.PeerConnection, error) {
		pcsMu.Lock()
		defer pcsMu.Unlock()
		if pcs[idx] != nil {
			return pcs[idx], nil
		}
		pc, err := pcAPI.NewPeerConnection(pcConfig)
		if err != nil {
			return nil, err
		}
		pcs[idx] = pc
		pc.OnICECandidate(func(c *webrtc.ICECandidate) {
			if c == nil {
				return
			}
			rid, _ := remotePeerID.Load().(string)
			if rid == "" {
				return
			}
			ci := c.ToJSON()
			_ = ws.write(sigMsg{Type: "ice", To: rid, Candidate: &ci, PcIdx: ptr(idx)})
		})
		pc.OnDataChannel(func(dc *webrtc.DataChannel) {
			label := dc.Label()
			if label == "control" {
				controlDC.Store(dc)
				dc.OnMessage(onControlMessage)
			} else {
				dc.OnMessage(onDataMessage)
			}
		})
		return pc, nil
	}

	// Bitmap reporter - every 200ms send current bitmap on the control DC.
	go func() {
		ticker := time.NewTicker(bitmapInterval)
		defer ticker.Stop()
		for range ticker.C {
			stMu.Lock()
			if finished && currentFileIdx >= fileCount-1 {
				stMu.Unlock()
				return // whole batch done
			}
			if recvBitmap == nil || finished {
				// finished mid-batch: pause reporting until the next meta
				// resets per-file state.
				stMu.Unlock()
				continue
			}
			bitmapVersion++
			payload, _ := json.Marshal(map[string]any{
				"type":     "bitmap",
				"version":  bitmapVersion,
				"received": receivedCount,
				"data":     b64URL.EncodeToString(recvBitmap),
				"fileIdx":  currentFileIdx,
			})
			stMu.Unlock()
			if dc, ok := controlDC.Load().(*webrtc.DataChannel); ok && dc != nil {
				_ = dc.SendText(string(payload))
			}
		}
	}()

	retiredSenders := map[string]bool{} // sender peer ids we switched away from (only the loop below touches it)
	go func() {
		for {
			var msg sigMsg
			if err := ws.readJSON(&msg); err != nil {
				if ws.closed.Load() {
					return
				}
				stMu.Lock()
				done := finished && currentFileIdx >= fileCount-1
				stMu.Unlock()
				if done {
					return
				}
				if !knockingOnFullRoom() {
					fmt.Fprintf(os.Stderr, "[ws] signaling lost: %v - reconnecting\n", err)
				}
				if ws.reconnectWithBackoff(nil) {
					continue
				}
				return
			}
			idx := 0
			if msg.PcIdx != nil {
				idx = *msg.PcIdx
			}
			if idx < 0 || idx >= numPCs {
				idx = 0
			}
			switch msg.Type {
			case "joined":
				roomFullTries = 0 // we are in; later reconnects are real news again
			case "offer":
				// A sender we already moved away from: its late offer (an ICE
				// restart queued while the line was down) must not pull us
				// back - that tore down the connections to the sender that
				// had just rejoined, and the transfer never resumed.
				if retiredSenders[msg.From] {
					continue
				}
				if prev, _ := remotePeerID.Load().(string); prev != "" && msg.From != "" && prev != msg.From {
					retiredSenders[prev] = true
					// A different sender took over the room (web page ->
					// CLI). Its offers are for brand-new connections: drop
					// the old ones. The partial file and bitmap stay; the
					// new sender's meta is answered with the bitmap.
					fmt.Fprintf(os.Stderr, "\nSender changed - continuing with the new sender.\n")
					senderGen.Add(1)
					pcsMu.Lock()
					old := append([]*webrtc.PeerConnection(nil), pcs...)
					for i := range pcs {
						pcs[i] = nil
					}
					pcsMu.Unlock()
					controlDC.Store((*webrtc.DataChannel)(nil))
					go func() {
						for _, pc := range old {
							if pc != nil {
								_ = pc.Close()
							}
						}
					}()
				}
				remotePeerID.Store(msg.From)
				pc, err := getOrCreatePc(idx)
				if err != nil {
					select {
					case transferDone <- err:
					default:
					}
					return
				}
				if msg.SDP == nil {
					continue
				}
				if err := pc.SetRemoteDescription(*msg.SDP); err != nil {
					select {
					case transferDone <- err:
					default:
					}
					return
				}
				ans, err := pc.CreateAnswer(nil)
				if err != nil {
					select {
					case transferDone <- err:
					default:
					}
					return
				}
				if err := pc.SetLocalDescription(ans); err != nil {
					select {
					case transferDone <- err:
					default:
					}
					return
				}
				rid, _ := remotePeerID.Load().(string)
				_ = ws.write(sigMsg{Type: "answer", To: rid, SDP: &ans, PcIdx: ptr(idx)})
			case "ice":
				if retiredSenders[msg.From] {
					continue
				}
				pcsMu.Lock()
				pc := pcs[idx]
				pcsMu.Unlock()
				if pc != nil && msg.Candidate != nil {
					_ = pc.AddICECandidate(*msg.Candidate)
				}
			case "peer-left":
				stMu.Lock()
				done := finished
				stMu.Unlock()
				if done {
					return
				}
				// The sender may be switching to the CLI (or coming back):
				// keep the partial file and wait as long as a stall may last.
				fmt.Fprintf(os.Stderr, "\nSender left - waiting up to %s for it (or a replacement sender)...\n", stallHardTimeout)
				gen := senderGen.Load()
				stMu.Lock()
				bytesAtLeave := receivedBytes
				stMu.Unlock()
				go func() {
					deadline := time.Now().Add(stallHardTimeout)
					for time.Now().Before(deadline) {
						time.Sleep(500 * time.Millisecond)
						stMu.Lock()
						isDone := finished || receivedBytes != bytesAtLeave
						stMu.Unlock()
						if isDone || senderGen.Load() != gen {
							return // finished, or a sender is feeding us again
						}
					}
					stMu.Lock()
					stillIncomplete := !finished
					stMu.Unlock()
					if stillIncomplete {
						select {
						case transferDone <- fmt.Errorf("sender disconnected before transfer completed"):
						default:
						}
					}
				}()
			case "error":
				// Taking over from a browser tab (beamdrop:// link): the tab
				// has left, but the server holds its slot for a reconnect
				// grace period. Keep knocking - the socket was closed on us,
				// so the next read fails and re-dials.
				if msg.Reason == "room_full" && waitForRoom && roomFullTries < 60 {
					if roomFullTries == 0 {
						fmt.Println("Waiting for the previous receiver to leave the room (up to ~40s)...")
					}
					roomFullTries++
					continue
				}
				select {
				case transferDone <- fmt.Errorf("signaling error: %s", msg.Reason):
				default:
				}
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	select {
	case err := <-transferDone:
		if err != nil {
			die(err)
		}
	case <-ctx.Done():
		die(fmt.Errorf("timeout"))
	}
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12] + "..."
}

// ============================================================================
// Self-update + helpers
// ============================================================================

func checkForUpdate() {
	if os.Getenv("BEAMDROP_NO_UPDATE_CHECK") == "1" {
		return
	}

	cacheDir := filepath.Join(os.TempDir(), "beamdrop")
	cacheFile := filepath.Join(cacheDir, "latest-tag")

	var latest string
	if info, err := os.Stat(cacheFile); err == nil && time.Since(info.ModTime()) < 6*time.Hour {
		if b, err := os.ReadFile(cacheFile); err == nil {
			latest = strings.TrimSpace(string(b))
		}
	}

	if latest == "" {
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("https://api.github.com/repos/s-saga011/beamdrop-cli/releases/latest")
		if err != nil {
			return
		}
		defer resp.Body.Close()
		var r struct {
			TagName string `json:"tag_name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			return
		}
		latest = strings.TrimSpace(r.TagName)
		if latest != "" {
			_ = os.MkdirAll(cacheDir, 0755)
			_ = os.WriteFile(cacheFile, []byte(latest), 0644)
		}
	}

	if latest == "" || !versionLess(Version, latest) {
		return
	}

	fmt.Fprintf(os.Stderr, "[beamdrop] update available: %s -> %s - run: beamdrop update\n", Version, latest)
	fmt.Fprintln(os.Stderr, "  (set BEAMDROP_NO_UPDATE_CHECK=1 to silence)")
	fmt.Fprintln(os.Stderr)
}

func runUpdate() {
	exePath, err := os.Executable()
	if err != nil {
		die(fmt.Errorf("locate self: %w", err))
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil {
		exePath = resolved
	}
	fmt.Printf("Current: %s (%s)\n", exePath, Version)

	fmt.Println("Checking GitHub for the latest release...")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("https://api.github.com/repos/s-saga011/beamdrop-cli/releases/latest")
	if err != nil {
		die(fmt.Errorf("github api: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		die(fmt.Errorf("github api status %d", resp.StatusCode))
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		die(fmt.Errorf("decode release: %w", err))
	}
	latest := rel.TagName
	if latest == "" {
		die(fmt.Errorf("github did not return a tag_name"))
	}

	if !versionLess(Version, latest) {
		fmt.Printf("Already at %s (latest is %s).\n", Version, latest)
		return
	}

	osName := runtime.GOOS
	arch := runtime.GOARCH
	ext := ""
	if osName == "windows" {
		ext = ".exe"
	}
	asset := fmt.Sprintf("beamdrop-%s-%s%s", osName, arch, ext)
	url := fmt.Sprintf("https://github.com/s-saga011/beamdrop-cli/releases/download/%s/%s", latest, asset)

	fmt.Printf("Downloading %s (%s)...\n", asset, latest)
	tmpFile := exePath + ".new"
	_ = os.Remove(tmpFile)

	var dlErr error
	for attempt := 1; attempt <= 5; attempt++ {
		if attempt > 1 {
			time.Sleep(2 * time.Second)
			fmt.Printf("  retry %d/5...\n", attempt)
		}
		dlErr = downloadTo(url, tmpFile)
		if dlErr == nil {
			break
		}
	}
	if dlErr != nil {
		_ = os.Remove(tmpFile)
		die(fmt.Errorf("download failed after 5 attempts: %w", dlErr))
	}

	if err := atomicReplaceBinary(exePath, tmpFile); err != nil {
		_ = os.Remove(tmpFile)
		die(fmt.Errorf("install: %w", err))
	}

	fmt.Printf("Updated %s -> %s\n", Version, latest)
}

func downloadTo(url, dest string) error {
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func atomicReplaceBinary(target, source string) error {
	if runtime.GOOS == "windows" {
		oldFile := target + ".old"
		_ = os.Remove(oldFile)
		if err := os.Rename(target, oldFile); err != nil {
			return fmt.Errorf("rename old: %w", err)
		}
		if err := os.Rename(source, target); err != nil {
			_ = os.Rename(oldFile, target)
			return fmt.Errorf("rename new: %w", err)
		}
		return nil
	}
	if err := os.Chmod(source, 0755); err != nil {
		return err
	}
	return os.Rename(source, target)
}

func cleanupStaleBinary() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil {
		exePath = resolved
	}
	_ = os.Remove(exePath + ".old")
}

func versionLess(a, b string) bool {
	aa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	bb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := len(aa)
	if len(bb) < n {
		n = len(bb)
	}
	for i := 0; i < n; i++ {
		ai, aerr := strconv.Atoi(aa[i])
		bi, berr := strconv.Atoi(bb[i])
		if aerr != nil || berr != nil {
			if aa[i] != bb[i] {
				return aa[i] < bb[i]
			}
			continue
		}
		if ai != bi {
			return ai < bi
		}
	}
	return len(aa) < len(bb)
}

const installSh = "https://raw.githubusercontent.com/s-saga011/beamdrop-cli/main/install.sh"
const installPs1 = "https://raw.githubusercontent.com/s-saga011/beamdrop-cli/main/install.ps1"

func printShareInstructions(room, shareURL string) {
	top, side, bottom := "┌─ Share with the recipient ──────────────────────────────────────", "│", "└──────────────────────────────────────────────────────────────────"
	if asciiUI {
		top, side, bottom = "+-- Share with the recipient -------------------------------------", "|", "+-----------------------------------------------------------------"
	}
	fmt.Println()
	fmt.Println(top)
	fmt.Println(side)
	fmt.Println(side + "  Full URL (works in any browser, includes E2E key):")
	fmt.Printf("%s    %s\n", side, shareURL)
	fmt.Println(side)
	fmt.Println(side + "  macOS / Linux CLI (auto-installs if missing):")
	fmt.Printf("%s    curl -fsSL %s | sh -s -- recv '%s'\n", side, installSh, shareURL)
	fmt.Println(side)
	fmt.Println(side + "  Windows PowerShell CLI (auto-installs if missing):")
	fmt.Printf("%s    & ([scriptblock]::Create((irm %s))) recv '%s'\n", side, installPs1, shareURL)
	fmt.Println(side)
	fmt.Println(side + "  Already installed - update first, then receive:")
	fmt.Printf("%s    beamdrop update && beamdrop recv '%s'\n", side, shareURL)
	fmt.Println(bottom)
	fmt.Println()
	if asciiUI {
		// A QR code needs block characters; in ASCII it would not scan.
		fmt.Println(qrOmittedNote())
	} else {
		qrterminal.GenerateHalfBlock(shareURL, qrterminal.L, os.Stdout)
	}
	fmt.Println()
	_ = room
}

func progressBar(pct float64, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(pct/100*float64(width) + 0.5)
	if filled > width {
		filled = width
	}
	full, empty := "█", "░"
	if asciiUI {
		full, empty = "#", "-"
	}
	return "[" + strings.Repeat(full, filled) + strings.Repeat(empty, width-filled) + "]"
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for n2 := n / unit; n2 >= unit; n2 /= unit {
		div *= unit
		exp++
	}
	units := "KMGTPE"
	return fmt.Sprintf("%.1f%cB", float64(n)/float64(div), units[exp])
}
