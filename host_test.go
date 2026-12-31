package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeExtension says hello with the given protocol, then echoes every framed
// request back, including the grant it arrived with.
func fakeExtension(t *testing.T, protocol int) *hostState {
	t.Helper()
	toExt, hostOut := io.Pipe()
	hostIn, fromExt := io.Pipe()
	h := newHostState(hostOut)
	go h.readExtension(hostIn)
	extensionOut = fromExt

	hello, _ := json.Marshal(map[string]any{"type": "hello", "version": "test", "protocol": protocol})
	binary.Write(fromExt, binary.LittleEndian, uint32(len(hello)))
	fromExt.Write(hello)

	go func() {
		for {
			var n uint32
			if err := binary.Read(toExt, binary.LittleEndian, &n); err != nil {
				return
			}
			buf := make([]byte, n)
			io.ReadFull(toExt, buf)
			var req struct {
				ID     string          `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
				Grant  string          `json:"grant"`
			}
			json.Unmarshal(buf, &req)
			resp, _ := json.Marshal(map[string]any{"id": req.ID, "ok": true, "result": map[string]any{"echo": req.Method, "params": req.Params, "grant": req.Grant}})
			binary.Write(fromExt, binary.LittleEndian, uint32(len(resp)))
			fromExt.Write(resp)
		}
	}()
	// Wait for the hello to land.
	for i := 0; i < 100; i++ {
		h.mu.Lock()
		ok := h.hello != nil
		h.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return h
}

// extensionOut writes framed messages as the fake extension.
var extensionOut io.Writer

func fromExtension(msg string) {
	binary.Write(extensionOut, binary.LittleEndian, uint32(len(msg)))
	extensionOut.Write([]byte(msg))
}

func roundTrip(t *testing.T, h *hostState, line string) string {
	t.Helper()
	cli, srv := net.Pipe()
	go h.serve(srv)
	cli.Write([]byte(line + "\n"))
	out, err := bufio.NewReader(cli).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A CLI connection gets the matching response back as one line, and the
// grant reaches the extension untouched.
func TestHostRoundTrip(t *testing.T) {
	h := fakeExtension(t, 3)
	line := roundTrip(t, h, `{"method":"tabs","params":{"tab":3},"grant":"abc.def"}`)
	if !strings.Contains(line, `"echo":"tabs"`) || !strings.Contains(line, `"tab":3`) || !strings.Contains(line, `"grant":"abc.def"`) {
		t.Fatalf("unexpected response %s", line)
	}
}

// Protocol 1 extensions run unsigned commands and protocol 2 trusts a pairing
// the platform never verified; the host refuses to drive either except for
// the reload that updates them.
func TestHostFailsClosedOnOutdatedExtension(t *testing.T) {
	h := fakeExtension(t, 2)
	if line := roundTrip(t, h, `{"method":"eval","params":{"expression":"1"},"grant":"x.y"}`); !strings.Contains(line, "extension_outdated") {
		t.Fatalf("outdated extension was driven: %s", line)
	}
	if line := roundTrip(t, h, `{"method":"reload_extension"}`); !strings.Contains(line, `"echo":"reload_extension"`) {
		t.Fatalf("reload must reach an outdated extension: %s", line)
	}
}

// The extension's connect request waits in the host until one watcher takes
// it; a cancel clears it; an idle watch times out empty.
func TestHostConnectRequest(t *testing.T) {
	h := fakeExtension(t, 3)
	if line := roundTrip(t, h, `{"method":"next_connect","timeout_ms":50}`); strings.TrimSpace(line) != `{"ok":true,"result":{}}` {
		t.Fatalf("idle watch: %s", line)
	}

	got := make(chan string, 1)
	go func() { got <- roundTrip(t, h, `{"method":"next_connect","timeout_ms":2000}`) }()
	time.Sleep(20 * time.Millisecond)
	fromExtension(`{"type":"connect_request","request":{"request_id":"r1","user":{"id":"u1"}}}`)
	select {
	case line := <-got:
		if !strings.Contains(line, `"request":{"request_id":"r1"`) {
			t.Fatalf("watch did not get the request: %s", line)
		}
	case <-time.After(time.Second):
		t.Fatal("watch never woke up")
	}
	// Taken once.
	if line := roundTrip(t, h, `{"method":"next_connect","timeout_ms":50}`); strings.Contains(line, "r1") {
		t.Fatalf("request delivered twice: %s", line)
	}

	fromExtension(`{"type":"connect_request","request":{"request_id":"r2"}}`)
	fromExtension(`{"type":"connect_cancel"}`)
	time.Sleep(20 * time.Millisecond)
	if line := roundTrip(t, h, `{"method":"next_connect","timeout_ms":50}`); strings.Contains(line, "r2") {
		t.Fatalf("cancelled request delivered: %s", line)
	}
}

func TestHostRejectsBeforeHello(t *testing.T) {
	h := newHostState(io.Discard)
	if line := roundTrip(t, h, `{"method":"tabs"}`); !strings.Contains(line, "extension_not_ready") {
		t.Fatalf("request before hello was forwarded: %s", line)
	}
}

// The CLI never sends a session: the extension takes it from the grant.
func TestBuildRequestSendsNoSession(t *testing.T) {
	t.Setenv("MOLTCODE_SESSION_ID", "s1")
	t.Setenv("MOLT_BROWSER_SESSION", "s2")
	a, _ := parseArgs([]string{"tabs"})
	_, p, _ := buildRequest("tabs", nil, a)
	if _, ok := p["session"]; ok {
		t.Fatalf("session leaked into params: %v", p)
	}
}

func TestFetchGrantNeedsLease(t *testing.T) {
	t.Setenv("MOLT_BROWSER_GRANT_URL", "")
	t.Setenv("MOLT_BROWSER_LEASE", "")
	if _, err := fetchGrant(); err == nil || !strings.HasPrefix(err.Error(), "no_grant") {
		t.Fatalf("expected no_grant, got %v", err)
	}
}

func TestFetchGrant(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer backend-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		if got["lease"] != "L" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":{"code":"bad_lease","message":"no"}}`))
			return
		}
		w.Write([]byte(`{"grant":"g.s"}`))
	}))
	defer srv.Close()
	t.Setenv("MOLT_BROWSER_GRANT_URL", srv.URL)
	t.Setenv("MOLTCODE_AUTH_TOKEN", "backend-token")
	t.Setenv("MOLTCODE_SESSION_ID", "sess")
	t.Setenv("MOLT_BROWSER_LEASE", "L")
	if g, err := fetchGrant(); err != nil || g != "g.s" || got["session_id"] != "sess" {
		t.Fatalf("grant %q err %v body %v", g, err, got)
	}
	t.Setenv("MOLT_BROWSER_LEASE", "wrong")
	if _, err := fetchGrant(); err == nil || !strings.HasPrefix(err.Error(), "bad_lease") {
		t.Fatalf("expected bad_lease, got %v", err)
	}
}

func TestHostRejectsOversizedRequest(t *testing.T) {
	h := newHostState(io.Discard)
	if err := h.send(make([]byte, maxToExtension+1)); err == nil {
		t.Fatal("expected the 1 MB limit to be enforced")
	}
}

func TestBuildRequest(t *testing.T) {
	a, _ := parseArgs([]string{"type", "g2:e4", "hello", "world", "--submit", "--tab", "9"})
	method, p, err := buildRequest(a.pos[0], a.pos[1:], a)
	if err != nil || method != "type" {
		t.Fatalf("got %s %v", method, err)
	}
	if p["target"] != "g2:e4" || p["text"] != "hello world" || p["submit"] != true || p["tab"] != 9 {
		t.Fatalf("bad params %v", p)
	}

	a, _ = parseArgs([]string{"click", "--xy", "10,20"})
	if _, _, err := buildRequest("click", nil, a); err == nil {
		t.Fatal("--xy without --capture must fail")
	}

	a, _ = parseArgs([]string{"fill", "Email", "sam@x.com", "Role", "Admin", "--submit"})
	_, p, err = buildRequest("fill", a.pos[1:], a)
	if err != nil || len(p["fields"].([]map[string]any)) != 2 || p["submit"] != true {
		t.Fatalf("bad fill %v %v", p, err)
	}

	a, _ = parseArgs([]string{"click", "Save", "draft"})
	_, p, _ = buildRequest("click", a.pos[1:], a)
	if p["target"] != "Save draft" {
		t.Fatalf("click target %v", p["target"])
	}

	a, _ = parseArgs([]string{"open", "example.com"})
	_, p, _ = buildRequest("open", a.pos[1:], a)
	if p["url"] != "https://example.com" {
		t.Fatalf("url not normalized: %v", p["url"])
	}

	a, _ = parseArgs([]string{"close"})
	method, p, err = buildRequest(a.pos[0], a.pos[1:], a)
	if err != nil || method != "close" || p["tab"] != nil {
		t.Fatalf("bad close: %s %v %v", method, p, err)
	}

	a, _ = parseArgs([]string{"close", "--tab", "42", "--allow-active"})
	method, p, err = buildRequest(a.pos[0], a.pos[1:], a)
	if err != nil || method != "close" || p["tab"] != 42 || p["share_active"] != true {
		t.Fatalf("bad close --tab: %s %v %v", method, p, err)
	}

	a, _ = parseArgs([]string{"close", "--tab", "nope"})
	if _, _, err := buildRequest(a.pos[0], a.pos[1:], a); err == nil {
		t.Fatal("close with non-numeric --tab must fail")
	}
}

func TestFetchGrantRecoversNewBackendPortAfterRestart(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/browser/grant" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(`{"grant":"restarted.grant"}`))
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	os.WriteFile(filepath.Join(dir, "local_backend.json"), []byte(`{"port":`+portStr+`}`), 0o600)

	t.Setenv("MOLT_DATA_DIR", dir)
	t.Setenv("MOLT_BROWSER_GRANT_URL", "http://127.0.0.1:1/api/browser/grant")
	t.Setenv("MOLTCODE_SESSION_ID", "sess-after-restart")
	t.Setenv("MOLT_BROWSER_LEASE", "L")

	g, err := fetchGrant()
	if err != nil || g != "restarted.grant" {
		t.Fatalf("expected port recovery grant, got %q err=%v", g, err)
	}
}

func TestMultiProfileSocketProtectionAndSelfHealing(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mb-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "bridge.sock")

	// Profile A is paired and owns bridge.sock.
	hostA := newHostState(io.Discard)
	hostA.sockPath = sock
	hostA.hello = json.RawMessage(`{"type":"hello","version":"0.4.6","protocol":3,"paired":{"pair_id":"p1","kid":"k1","user_id":"u1"}}`)
	hostA.parsed = helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "p1", Kid: "k1", UserID: "u1"}}
	hostA.proto = 3
	if err := hostA.claimSocket(sock); err != nil {
		t.Fatalf("claimSocket A: %v", err)
	}
	defer hostA.releaseSocket()

	if !existingSocketPaired(sock) {
		t.Fatal("expected existingSocketPaired to detect paired Profile A")
	}

	// Unpaired Profile B yields instead of stealing bridge.sock, and reports other_profile_active.
	hostB := newHostState(io.Discard)
	hostB.sockPath = sock
	hostB.ownsSocket = false
	hostB.hello = json.RawMessage(`{"type":"hello","version":"0.4.6","protocol":3,"paired":null}`)
	bs := hostB.queryBackendStatus(false)
	if bs.Usable || bs.Code != "other_profile_active" {
		t.Fatalf("expected other_profile_active on yielded profile, got %+v", bs)
	}

	// Simulate bridge.sock accidentally unlinked on disk: Profile A self-heals on checkSocketHealth.
	_ = os.Remove(sock)
	hostA.checkSocketHealth(sock)
	if !existingSocketPaired(sock) {
		t.Fatal("expected Profile A to re-bind missing bridge.sock automatically")
	}
}

func TestClosingOlderProfileListenerDoesNotUnlinkNewerProfilesSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mb-own-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "bridge.sock")

	hostA := newHostState(io.Discard)
	hostA.sockPath = sock
	hostA.hello = sanitizeHello(helloPayload{
		Version:  "0.4.6",
		Protocol: 3,
		Paired:   &helloPaired{PairID: "pair-A", Kid: "kA", UserID: "u1"},
	})
	hostA.parsed = helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "pair-A", Kid: "kA", UserID: "u1"}}
	hostA.proto = 3
	if err := hostA.claimSocket(sock); err != nil {
		t.Fatalf("claimSocket A: %v", err)
	}

	// Profile B explicitly takes over bridge.sock (new inode at `sock`).
	hostB := newHostState(io.Discard)
	hostB.sockPath = sock
	hostB.hello = sanitizeHello(helloPayload{
		Version:  "0.4.6",
		Protocol: 3,
		Paired:   &helloPaired{PairID: "pair-B", Kid: "kB", UserID: "u1"},
	})
	hostB.parsed = helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "pair-B", Kid: "kB", UserID: "u1"}}
	hostB.proto = 3
	if err := hostB.claimSocket(sock); err != nil {
		t.Fatalf("claimSocket B: %v", err)
	}
	defer hostB.releaseSocket()

	// Profile A detects takeover and later exits (closing its old UnixListener).
	// Neither checkSocketHealth nor releaseSocket may unlink Profile B's socket!
	hostA.checkSocketHealth(sock)
	hostA.releaseSocket()

	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("Profile B socket was unlinked when Profile A closed: %v", err)
	}
	if !existingSocketPaired(sock) {
		t.Fatal("expected Profile B socket to remain live and answer hello")
	}
}

func TestAuthenticatedStatusProofAndFailClosedWithoutBackendVerdict(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MOLT_DATA_DIR", dir)
	t.Setenv("MOLT_BROWSER_BACKEND_URL", "")

	host := newHostState(io.Discard)
	rawHello := helloPayload{
		Version:  "0.4.6",
		Protocol: 3,
		Browser:  "Chrome",
		Paired: &helloPaired{
			PairID:           "pair-1",
			Kid:              "kid-1",
			PublicKey:        "pub-secret",
			BrowserInstallID: "install-secret",
			StatusToken:      "tok-secret",
			UserID:           "user-1",
			Email:            "a@x.io",
		},
	}
	host.hello = sanitizeHello(rawHello)
	host.parsed = rawHello
	host.proto = 3

	// Sanitized hello exposed over bridge.sock must NEVER include secret proof fields.
	if strings.Contains(string(host.hello), "tok-secret") ||
		strings.Contains(string(host.hello), "install-secret") ||
		strings.Contains(string(host.hello), "pub-secret") {
		t.Fatalf("public hello leaked pairing proof material: %s", string(host.hello))
	}

	// 1. No local_backend.json -> fail closed (molt_not_running), NEVER usable: true.
	if st := host.queryBackendStatus(false); st.Usable || st.Code != "molt_not_running" {
		t.Fatalf("expected fail-closed molt_not_running without backend, got %+v", st)
	}

	// 2. Backend 404 (or missing positive verdict) -> fail closed, NEVER usable: true.
	mode := "404"
	var sawHeader string
	var sawToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/browser/status" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sawHeader = r.Header.Get("X-Molt-Browser-Client")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		sawToken, _ = body["status_token"].(string)
		switch mode {
		case "404":
			w.WriteHeader(http.StatusNotFound)
		case "401":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"usable":false}`))
		case "ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"usable":true,"code":"connected","message":"Connected"}`))
		}
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	_ = os.WriteFile(filepath.Join(dir, "local_backend.json"), []byte(`{"port":`+portStr+`}`), 0o600)

	if st := host.queryBackendStatus(false); st.Usable || st.Code != "molt_unreachable" {
		t.Fatalf("expected fail-closed molt_unreachable on 404, got %+v", st)
	}
	if sawHeader != "1" || sawToken != "tok-secret" {
		t.Fatalf("expected POST with X-Molt-Browser-Client=1 and status_token, got header=%q token=%q", sawHeader, sawToken)
	}

	mode = "401"
	if st := host.queryBackendStatus(false); st.Usable || st.Code != "pair_mismatch" {
		t.Fatalf("expected pair_mismatch on 401 proof rejection, got %+v", st)
	}

	mode = "ok"
	if st := host.queryBackendStatus(false); !st.Usable || st.Code != "connected" {
		t.Fatalf("expected usable=true only on explicit 200 connected verdict, got %+v", st)
	}
}

func TestConcurrentSocketTakeoverNeverUnlinksWinningProfilesSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mb-race-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "bridge.sock")

	for round := 0; round < 40; round++ {
		const losers = 6
		older := make([]*hostState, losers)
		for i := 0; i < losers; i++ {
			h := newHostState(io.Discard)
			h.sockPath = sock
			id := fmt.Sprintf("old-%d-%d", round, i)
			p := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: id, Kid: "k", UserID: "u1"}}
			h.hello = sanitizeHello(p)
			h.parsed = p
			h.proto = 3
			older[i] = h
		}
		if err := older[0].claimSocket(sock); err != nil {
			t.Fatalf("round %d initial claim: %v", round, err)
		}

		winnerID := fmt.Sprintf("winner-%d", round)
		winner := newHostState(io.Discard)
		winner.sockPath = sock
		wp := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: winnerID, Kid: "kw", UserID: "u1"}}
		winner.hello = sanitizeHello(wp)
		winner.parsed = wp
		winner.proto = 3

		startGate := make(chan struct{})
		var wg sync.WaitGroup
		for i := 1; i < losers; i++ {
			wg.Add(1)
			go func(h *hostState) {
				defer wg.Done()
				<-startGate
				_ = h.claimSocket(sock)
				h.releaseSocket()
			}(older[i])
		}
		wg.Add(1)
		go func(h *hostState) {
			defer wg.Done()
			<-startGate
			h.releaseSocket()
		}(older[0])
		close(startGate)
		wg.Wait()

		// Race the final winner takeover directly against an older host releasing right now.
		lateOld := newHostState(io.Discard)
		lateOld.sockPath = sock
		lp := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "late", Kid: "kl", UserID: "u1"}}
		lateOld.hello = sanitizeHello(lp)
		lateOld.parsed = lp
		lateOld.proto = 3
		if err := lateOld.claimSocket(sock); err != nil {
			t.Fatalf("round %d lateOld claim: %v", round, err)
		}

		raceGate := make(chan struct{})
		var raceWg sync.WaitGroup
		raceWg.Add(2)
		go func() {
			defer raceWg.Done()
			<-raceGate
			lateOld.releaseSocket()
		}()
		go func() {
			defer raceWg.Done()
			<-raceGate
			if err := winner.claimSocket(sock); err != nil {
				t.Errorf("round %d winner claim: %v", round, err)
			}
		}()
		close(raceGate)
		raceWg.Wait()

		// Regardless of which acquired the lock first: if lateOld released AFTER winner claimed,
		// winner's socket MUST still exist and serve winner's hello!
		if _, statErr := os.Lstat(sock); statErr != nil {
			t.Fatalf("round %d: winning socket was unlinked during concurrent releaseSocket: %v", round, statErr)
		}
		if !existingSocketPaired(sock) {
			t.Fatalf("round %d: winning socket is not answering hello after concurrent takeover", round)
		}
		winner.releaseSocket()
	}
}

func TestDelayedStatusVerdictFromOlderPairingGenerationIsDropped(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MOLT_DATA_DIR", dir)
	t.Setenv("MOLT_BROWSER_BACKEND_URL", "")

	enteredPairA := make(chan struct{})
	releasePairA := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["pair_id"] == "pair-A" {
			close(enteredPairA)
			<-releasePairA
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"usable":true,"code":"connected","message":"Connected A"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"usable":false}`))
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	_ = os.WriteFile(filepath.Join(dir, "local_backend.json"), []byte(`{"port":`+portStr+`}`), 0o600)

	var outBuf bytes.Buffer
	host := newHostState(&outBuf)

	// Start with pair-A (epoch 1) through `hello` + `pairing_proof`.
	helloA := helloPayload{
		Version:  "0.4.6",
		Protocol: 3,
		Paired:   &helloPaired{PairID: "pair-A", Kid: "kA", UserID: "u1"},
	}
	host.hello = sanitizeHello(helloA)
	host.parsed = helloA
	host.proof = &helloPaired{PairID: "pair-A", Kid: "kA", StatusToken: "tok-A", UserID: "u1"}
	host.extEpoch = 1
	host.authGen = 1
	host.supportsStatusPush = true

	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		host.syncBackendStatus(true)
	}()

	<-enteredPairA

	// While pair-A's positive HTTP verdict is in flight, the extension disconnects / switches to pair-B (epoch 2).
	host.mu.Lock()
	helloB := helloPayload{
		Version:  "0.4.6",
		Protocol: 3,
		Paired:   &helloPaired{PairID: "pair-B", Kid: "kB", UserID: "u1"},
	}
	host.hello = sanitizeHello(helloB)
	host.parsed = helloB
	host.proof = &helloPaired{PairID: "pair-B", Kid: "kB", StatusToken: "tok-B", UserID: "u1"}
	host.extEpoch = 2
	host.authGen++
	host.lastStatus = nil
	host.mu.Unlock()

	host.syncBackendStatus(true)

	// Now pair-A's delayed HTTP 200 `{usable:true}` completes: host MUST drop it!
	close(releasePairA)
	<-doneA

	raw := outBuf.Bytes()
	var msgs []map[string]any
	for len(raw) >= 4 {
		n := binary.LittleEndian.Uint32(raw[:4])
		raw = raw[4:]
		var m map[string]any
		if err := json.Unmarshal(raw[:n], &m); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
		raw = raw[n:]
	}
	if len(msgs) != 1 {
		t.Fatalf("expected exactly 1 backend_status message (for pair-B), got %d: %+v", len(msgs), msgs)
	}
	if msgs[0]["pair_id"] != "pair-B" || msgs[0]["epoch"] != float64(2) {
		t.Fatalf("expected message stamped for pair-B epoch 2, got %+v", msgs[0])
	}
	st, _ := msgs[0]["status"].(map[string]any)
	if st["usable"] != false {
		t.Fatalf("expected pair-B usable=false, got %+v", st)
	}
}

func TestDelayedConnectedVerdictNeverOverwritesNewerSignedOutVerdictForSamePairing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MOLT_DATA_DIR", dir)
	t.Setenv("MOLT_BROWSER_BACKEND_URL", "")

	var callNum atomic.Int64
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"usable":true,"code":"connected","message":"Connected"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"usable":false,"code":"molt_signed_out","message":"Molt is signed out"}`))
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	_ = os.WriteFile(filepath.Join(dir, "local_backend.json"), []byte(`{"port":`+portStr+`}`), 0o600)

	var outBuf bytes.Buffer
	host := newHostState(&outBuf)
	hello := helloPayload{
		Version:  "0.4.6",
		Protocol: 3,
		Paired:   &helloPaired{PairID: "pair-same", Kid: "k1", UserID: "u1"},
	}
	host.hello = sanitizeHello(hello)
	host.parsed = hello
	host.proof = &helloPaired{PairID: "pair-same", Kid: "k1", StatusToken: "tok-1", UserID: "u1"}
	host.extEpoch = 1
	host.authGen = 1
	host.supportsStatusPush = true

	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		host.syncBackendStatus(true)
	}()

	<-firstEntered

	// Newer status check for the EXACT SAME pairing sees Molt signed out and finishes first.
	host.syncBackendStatus(true)

	// Older Connected HTTP response completes late: MUST NOT overwrite the newer molt_signed_out verdict!
	close(releaseFirst)
	<-firstDone

	raw := outBuf.Bytes()
	var msgs []map[string]any
	for len(raw) >= 4 {
		n := binary.LittleEndian.Uint32(raw[:4])
		raw = raw[4:]
		var m map[string]any
		if err := json.Unmarshal(raw[:n], &m); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
		raw = raw[n:]
	}
	if len(msgs) != 1 {
		t.Fatalf("expected only the newer molt_signed_out verdict to be delivered, got %d: %+v", len(msgs), msgs)
	}
	st, _ := msgs[0]["status"].(map[string]any)
	if st["usable"] != false || st["code"] != "molt_signed_out" {
		t.Fatalf("expected final verdict molt_signed_out (usable=false), got %+v", st)
	}

	// Unchanged status across non-forced polls (`syncBackendStatus(false)`) must NOT re-send to Chrome!
	beforeLen := outBuf.Len()
	host.syncBackendStatus(false)
	host.syncBackendStatus(false)
	if outBuf.Len() != beforeLen {
		t.Fatalf("expected unchanged poll status to be deduplicated, wrote %d extra bytes", outBuf.Len()-beforeLen)
	}
}

func TestCliConnectAndUnpairStdinFlagsDeliverToBridge(t *testing.T) {
	if os.Getenv("MOLT_TEST_SUBPROC") == "cli_pairing" {
		os.Args = append([]string{os.Args[0]}, strings.Split(os.Getenv("MOLT_TEST_CLI_ARGS"), " ")...)
		main()
		return
	}

	// 1. Direct parseArgs verification on exact commands Molt sends (`connect --stdin` and `unpair --stdin`).
	for _, cmd := range []string{"connect", "unpair"} {
		a, err := parseArgs([]string{cmd, "--stdin"})
		if err != nil {
			t.Fatalf("parseArgs([%q, \"--stdin\"]) failed: %v", cmd, err)
		}
		if len(a.pos) != 1 || a.pos[0] != cmd || !a.has("stdin") {
			t.Fatalf("unexpected parsed args for %s --stdin: %+v", cmd, a)
		}
	}

	// 2. Real subprocess end-to-end delivery over bridge.sock for both `connect --stdin` and `unpair --stdin`.
	dir, err := os.MkdirTemp("/tmp", "mb-stdin-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	host := fakeExtension(t, 3)
	sock := filepath.Join(dir, "bridge.sock")
	host.sockPath = sock
	if err := host.claimSocket(sock); err != nil {
		t.Fatal(err)
	}
	defer host.releaseSocket()

	for _, tc := range []struct {
		cliArgs string
		stdin   string
		want    string
	}{
		{
			cliArgs: "connect --stdin",
			stdin:   `{"request_id":"req-1","kid":"k1","public_key":"pk1","token":"t1","status_token":"st-secret"}` + "\n",
			want:    `"echo":"connect_accept"`,
		},
		{
			cliArgs: "unpair --stdin",
			stdin:   "signed-revoke-jwt\n",
			want:    `"echo":"unpair"`,
		},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=TestCliConnectAndUnpairStdinFlagsDeliverToBridge")
		cmd.Env = append(os.Environ(),
			"MOLT_TEST_SUBPROC=cli_pairing",
			"MOLT_TEST_CLI_ARGS="+tc.cliArgs,
			"MOLT_PLUGIN_STATE_DIR="+dir,
			"MOLT_BROWSER_HOST_DIRS="+filepath.Join(dir, "hosts"),
			"HOME="+dir,
		)
		cmd.Stdin = strings.NewReader(tc.stdin)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("subprocess %q failed (%v): %s", tc.cliArgs, runErr, string(out))
		}
		if !strings.Contains(string(out), tc.want) {
			t.Fatalf("subprocess %q output %q did not contain %q", tc.cliArgs, string(out), tc.want)
		}
	}
}

func TestCrossProcessSocketTakeoverNeverUnlinksWinningProfilesSocket(t *testing.T) {
	if os.Getenv("MOLT_TEST_SUBPROC") == "sock_claim_release" {
		sock := os.Getenv("MOLT_TEST_SOCK")
		h := newHostState(io.Discard)
		h.sockPath = sock
		p := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "child", Kid: "kc", UserID: "u1"}}
		h.hello = sanitizeHello(p)
		h.parsed = p
		h.proto = 3
		_ = h.claimSocket(sock)
		time.Sleep(3 * time.Millisecond)
		h.releaseSocket()
		return
	}

	dir, err := os.MkdirTemp("/tmp", "mb-xproc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "bridge.sock")

	for round := 0; round < 10; round++ {
		cmd := exec.Command(os.Args[0], "-test.run=TestCrossProcessSocketTakeoverNeverUnlinksWinningProfilesSocket")
		cmd.Env = append(os.Environ(),
			"MOLT_TEST_SUBPROC=sock_claim_release",
			"MOLT_TEST_SOCK="+sock,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// Wait briefly for child to claim `sock`, then take over in parent while child releases!
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, stErr := os.Lstat(sock); stErr == nil {
				break
			}
			time.Sleep(500 * time.Microsecond)
		}

		winner := newHostState(io.Discard)
		winner.sockPath = sock
		wp := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "parent-win", Kid: "kp", UserID: "u1"}}
		winner.hello = sanitizeHello(wp)
		winner.parsed = wp
		winner.proto = 3
		if err := winner.claimSocket(sock); err != nil {
			t.Fatalf("round %d parent claimSocket: %v", round, err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("round %d child wait: %v", round, err)
		}

		if _, stErr := os.Lstat(sock); stErr != nil {
			t.Fatalf("round %d: cross-process child releaseSocket unlinked parent winner's socket: %v", round, stErr)
		}
		if !existingSocketPaired(sock) {
			t.Fatalf("round %d: parent winner socket not answering hello", round)
		}
		winner.releaseSocket()
	}
}

func TestFailedSocketFileLockRefusesTakeoverAndPreservesExistingSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mb-lockfail-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "bridge.sock")

	hostA := newHostState(io.Discard)
	hostA.sockPath = sock
	pA := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "host-A", Kid: "kA", UserID: "u1"}}
	hostA.hello = sanitizeHello(pA)
	hostA.parsed = pA
	hostA.proto = 3
	if err := hostA.claimSocket(sock); err != nil {
		t.Fatalf("hostA claimSocket: %v", err)
	}
	defer func() {
		_ = os.RemoveAll(sock + ".lock")
		hostA.releaseSocket()
	}()

	// Break the lock path by replacing `bridge.sock.lock` with a directory so `os.OpenFile` fails!
	_ = os.Remove(sock + ".lock")
	if err := os.Mkdir(sock+".lock", 0o700); err != nil {
		t.Fatal(err)
	}

	hostB := newHostState(io.Discard)
	hostB.sockPath = sock
	pB := helloPayload{Version: "0.4.6", Protocol: 3, Paired: &helloPaired{PairID: "host-B", Kid: "kB", UserID: "u1"}}
	hostB.hello = sanitizeHello(pB)
	hostB.parsed = pB
	hostB.proto = 3
	if err := hostB.claimSocket(sock); err == nil {
		t.Fatal("expected hostB.claimSocket to fail when socket lock cannot be opened")
	}

	// Host A's socket MUST remain intact and still serve Host A's hello!
	if _, stErr := os.Lstat(sock); stErr != nil {
		t.Fatalf("existing socket was removed despite failed lock: %v", stErr)
	}
	if !existingSocketPaired(sock) {
		t.Fatal("expected Host A's socket to remain live when Host B failed to acquire lock")
	}
}
