package main

// Native messaging host. Chrome starts this process when the Molt extension
// calls chrome.runtime.connectNative, and talks to it over stdin/stdout with
// 4-byte little-endian length-prefixed JSON. The host opens a unix socket in
// the plugin state dir; each CLI invocation connects, sends one request line
// and reads one response line. No TCP port is ever opened.
//
// The host holds no secrets and makes no auth decisions beyond failing
// closed on an extension too old to check grants: it relays each request's
// grant untouched and the extension verifies it. It also synchronizes live
// usability with the local Molt backend (`/api/browser/status`) so the
// extension popup and agents always report the same connection truth, and
// prevents an unpaired second Chrome profile from hijacking an active paired
// profile's bridge socket.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Chrome refuses host-to-extension messages over 1 MB.
const maxToExtension = 1 << 20

// Extensions older than this protocol either execute unsigned commands or
// trust a pairing the platform never verified, so the host refuses to drive
// them.
const minProtocol = 3

// How long `molt-browser watch` waits for a connect request by default.
const defaultWatch = 50 * time.Second

// How long a connect request stays pending in the host across Molt restarts.
const connectRequestTTL = 2 * time.Minute

// Methods an outdated extension may still receive: reloading picks up the
// updated unpacked build, which is how it stops being outdated.
var preAuthMethods = map[string]bool{"reload_extension": true}

type helloPaired struct {
	PairID string `json:"pair_id"`
	Kid    string `json:"kid"`
	UserID string `json:"user_id"`
	Email  string `json:"email"`
}

type helloPayload struct {
	Version  string       `json:"version"`
	Browser  string       `json:"browser"`
	Protocol int          `json:"protocol"`
	Paired   *helloPaired `json:"paired"`
}

type pendingConnect struct {
	raw         json.RawMessage
	delivered   bool
	deliveredAt time.Time
	expiresAt   time.Time
}

type backendStatus struct {
	Usable            bool     `json:"usable"`
	Code              string   `json:"code"`
	Message           string   `json:"message"`
	Fix               string   `json:"fix,omitempty"`
	MachineName       string   `json:"machine_name,omitempty"`
	PendingRequest    bool     `json:"pending_request"`
	ConnectedMachines []string `json:"connected_machines,omitempty"`
}

type hostState struct {
	out     io.Writer
	outMu   sync.Mutex
	nextID  atomic.Int64
	mu      sync.Mutex
	waiting map[string]chan json.RawMessage
	hello   json.RawMessage
	parsed  helloPayload
	proto   int
	helloCh chan struct{}
	// Socket ownership across multiple Chrome profiles / restarts.
	sockPath   string
	ln         net.Listener
	boundStat  os.FileInfo
	ownsSocket bool
	// The extension's pending connect request and a channel closed whenever
	// it changes, for `next_connect` waiters.
	connect    *pendingConnect
	changed    chan struct{}
	lastStatus []byte
}

func runHost() {
	state := stateDir()
	if err := os.MkdirAll(state, 0o700); err != nil {
		fatalf("state dir: %v", err)
	}
	logFile, err := os.OpenFile(filepath.Join(state, "host.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		log.SetOutput(logFile)
	}
	log.Printf("host start pid=%d args=%v", os.Getpid(), os.Args[1:])

	sock := socketPath()
	h := newHostState(os.Stdout)
	h.sockPath = sock
	h.ownsSocket = false

	// Tell the extension the bridge binary is up right away so it sends `hello`.
	ready, _ := json.Marshal(map[string]any{"type": "ready", "version": version, "min_protocol": minProtocol, "pid": os.Getpid()})
	if err := h.send(ready); err != nil {
		log.Printf("ready: %v", err)
	}

	done := make(chan struct{})
	go func() {
		h.readExtension(os.Stdin)
		close(done)
	}()

	// If another Chrome profile already owns bridge.sock with an active pairing,
	// wait briefly for our own extension's hello so an unpaired second profile
	// does not hijack the paired profile's socket.
	if existingSocketPaired(sock) {
		select {
		case <-h.helloCh:
		case <-time.After(800 * time.Millisecond):
		case <-done:
			return
		}
	}

	if !existingSocketPaired(sock) || h.isExtensionPaired() || h.hasPendingConnect() {
		if err := h.claimSocket(sock); err != nil {
			log.Printf("listen %s: %v", sock, err)
		}
	} else {
		log.Printf("yielding %s to already-paired Chrome profile", sock)
	}
	h.syncBackendStatus(true)

	updated := make(chan struct{})
	if exe, err := os.Executable(); err == nil {
		launcher := filepath.Join(state, "native-host")
		go func() {
			if h.watchInstall(func() string { return installFingerprint(exe, launcher) }, 5*time.Second, done) {
				log.Printf("plugin updated on disk, exiting so Chrome starts the new host")
				close(updated)
			}
		}()
	}

	go h.maintainSocketAndStatus(sock, done)

	select {
	case <-done:
		log.Printf("extension disconnected, exiting")
	case <-updated:
	}
	h.releaseSocket()
}

func newHostState(out io.Writer) *hostState {
	return &hostState{
		out:        out,
		waiting:    map[string]chan json.RawMessage{},
		helloCh:    make(chan struct{}),
		changed:    make(chan struct{}),
		ownsSocket: true,
	}
}

func (h *hostState) isExtensionPaired() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.parsed.Paired != nil && h.parsed.Paired.PairID != ""
}

func (h *hostState) hasPendingConnect() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.connect != nil && time.Now().Before(h.connect.expiresAt)
}

func (h *hostState) claimSocket(sock string) error {
	h.mu.Lock()
	if h.ownsSocket && h.ln != nil && h.boundStat != nil {
		if cur, err := os.Stat(sock); err == nil && os.SameFile(h.boundStat, cur) {
			h.mu.Unlock()
			return nil
		}
	}
	oldLn := h.ln
	h.ln = nil
	h.ownsSocket = false
	h.boundStat = nil
	h.mu.Unlock()
	if oldLn != nil {
		_ = oldLn.Close()
	}

	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	_ = os.Chmod(sock, 0o600)
	fi, _ := os.Stat(sock)

	h.mu.Lock()
	h.ln = ln
	h.boundStat = fi
	h.ownsSocket = true
	h.mu.Unlock()

	go func(listener net.Listener) {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go h.serve(conn)
		}
	}(ln)
	return nil
}

func (h *hostState) releaseSocket() {
	h.mu.Lock()
	ln := h.ln
	bound := h.boundStat
	sock := h.sockPath
	owned := h.ownsSocket
	h.ln = nil
	h.ownsSocket = false
	h.boundStat = nil
	h.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	// Remove the socket file only if it is still the exact inode we created.
	if owned && sock != "" && bound != nil {
		if cur, err := os.Stat(sock); err == nil && os.SameFile(bound, cur) {
			_ = os.Remove(sock)
		}
	}
}

func (h *hostState) maintainSocketAndStatus(sock string, done <-chan struct{}) {
	sockTick := time.NewTicker(2 * time.Second)
	statusTick := time.NewTicker(5 * time.Second)
	defer sockTick.Stop()
	defer statusTick.Stop()

	for {
		select {
		case <-done:
			return
		case <-sockTick.C:
			h.checkSocketHealth(sock)
		case <-statusTick.C:
			h.syncBackendStatus(false)
		}
	}
}

func (h *hostState) checkSocketHealth(sock string) {
	h.mu.Lock()
	owned := h.ownsSocket
	bound := h.boundStat
	ln := h.ln
	wantSocket := owned || (h.parsed.Paired != nil && h.parsed.Paired.PairID != "") || (h.connect != nil && time.Now().Before(h.connect.expiresAt))
	h.mu.Unlock()

	cur, err := os.Stat(sock)
	if owned && bound != nil {
		if err != nil || !os.SameFile(bound, cur) {
			if err == nil && socketAlive(sock) {
				// Another profile actively took over bridge.sock.
				h.mu.Lock()
				h.ownsSocket = false
				h.boundStat = nil
				h.ln = nil
				h.mu.Unlock()
				if ln != nil {
					_ = ln.Close()
				}
				log.Printf("socket %s taken over by another host", sock)
				h.syncBackendStatus(true)
				return
			}
			// Socket was unlinked (e.g. second profile closed): re-bind ours.
			log.Printf("re-binding missing socket %s", sock)
			_ = h.claimSocket(sock)
			h.syncBackendStatus(true)
			return
		}
	} else if !owned && wantSocket && (err != nil || !socketAlive(sock)) {
		log.Printf("claiming free socket %s", sock)
		_ = h.claimSocket(sock)
		h.syncBackendStatus(true)
	}
}

func socketAlive(sock string) bool {
	c, err := net.DialTimeout("unix", sock, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func existingSocketPaired(sock string) bool {
	c, err := net.DialTimeout("unix", sock, 250*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := c.Write([]byte(`{"method":"hello"}` + "\n")); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	var resp struct {
		OK     bool         `json:"ok"`
		Result helloPayload `json:"result"`
	}
	if json.Unmarshal(line, &resp) != nil || !resp.OK {
		return false
	}
	return resp.Result.Paired != nil && resp.Result.Paired.PairID != ""
}

// setConnect replaces the pending connect request (nil clears it) and wakes
// every waiter. Callers hold h.mu.
func (h *hostState) setConnect(req json.RawMessage) {
	if len(req) == 0 {
		h.connect = nil
	} else {
		h.connect = &pendingConnect{
			raw:       req,
			delivered: false,
			expiresAt: time.Now().Add(connectRequestTTL),
		}
	}
	close(h.changed)
	h.changed = make(chan struct{})
}

// takeConnect waits up to timeout for an undelivered connect request and hands
// it to one watcher. The request stays remembered until answered, cancelled, or
// expired so a Molt restart mid-wait can re-receive it.
func (h *hostState) takeConnect(timeout time.Duration) json.RawMessage {
	deadline := time.After(timeout)
	for {
		h.mu.Lock()
		now := time.Now()
		if h.connect != nil && now.After(h.connect.expiresAt) {
			h.connect = nil
		}
		if h.connect != nil && !h.connect.delivered {
			h.connect.delivered = true
			h.connect.deliveredAt = now
			raw := h.connect.raw
			h.mu.Unlock()
			return raw
		}
		changed := h.changed
		h.mu.Unlock()
		select {
		case <-changed:
		case <-deadline:
			return nil
		}
	}
}

func (h *hostState) readExtension(r io.Reader) {
	br := bufio.NewReader(r)
	helloSignaled := false
	for {
		var n uint32
		if err := binary.Read(br, binary.LittleEndian, &n); err != nil {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		var head struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal(buf, &head); err != nil {
			log.Printf("bad message from extension: %v", err)
			continue
		}
		if head.Type == "check_status" {
			go h.syncBackendStatus(true)
			continue
		}
		if head.Type == "connect_request" || head.Type == "connect_cancel" {
			var msg struct {
				Request json.RawMessage `json:"request"`
			}
			_ = json.Unmarshal(buf, &msg)
			if head.Type == "connect_request" && len(msg.Request) > 0 && h.sockPath != "" {
				// User explicitly clicked Connect in this profile: take over bridge.sock.
				_ = h.claimSocket(h.sockPath)
			}
			h.mu.Lock()
			if head.Type == "connect_request" && len(msg.Request) > 0 {
				h.setConnect(msg.Request)
			} else {
				h.setConnect(nil)
			}
			h.mu.Unlock()
			log.Printf("%s", head.Type)
			go h.syncBackendStatus(true)
			continue
		}
		if head.Type == "hello" {
			var hello helloPayload
			_ = json.Unmarshal(buf, &hello)
			h.mu.Lock()
			h.hello = buf
			h.parsed = hello
			h.proto = hello.Protocol
			h.mu.Unlock()
			if !helloSignaled {
				helloSignaled = true
				close(h.helloCh)
			}
			log.Printf("hello %s", buf)
			go h.syncBackendStatus(true)
			continue
		}
		h.mu.Lock()
		ch := h.waiting[head.ID]
		delete(h.waiting, head.ID)
		h.mu.Unlock()
		log.Printf("<- %s %.300s", head.ID, buf)
		if ch != nil {
			ch <- buf
		}
	}
}

func (h *hostState) queryBackendStatus(includePeers bool) backendStatus {
	h.mu.Lock()
	owned := h.ownsSocket
	hello := h.parsed
	hasHello := h.hello != nil
	h.mu.Unlock()

	if !owned {
		return backendStatus{
			Usable:  false,
			Code:    "other_profile_active",
			Message: "Another Chrome profile is connected to Molt on this computer.",
			Fix:     "Click Connect in this Chrome profile's Molt extension to switch Molt here.",
		}
	}
	if !hasHello {
		return backendStatus{
			Usable:  false,
			Code:    "extension_not_ready",
			Message: "The Molt Chrome extension is still starting.",
			Fix:     "Retry in a moment.",
		}
	}
	if status, ok := queryLocalBackendStatus(hello.Paired, includePeers); ok {
		return status
	}
	// Standalone mode (no local_backend.json on disk, e.g. isolated fake e2e).
	if hello.Paired != nil && hello.Paired.PairID != "" {
		return backendStatus{
			Usable:  true,
			Code:    "connected",
			Message: "Connected. Agents can use this browser.",
		}
	}
	return backendStatus{
		Usable:  false,
		Code:    "unpaired",
		Message: "Chrome is not connected to Molt.",
		Fix:     "In Chrome, open the Molt extension, sign in if needed, click Connect, then click Allow in the Molt app.",
	}
}

func queryLocalBackendStatus(paired *helloPaired, includePeers bool) (backendStatus, bool) {
	base, configured := localBackendBaseURL()
	if !configured {
		return backendStatus{}, false
	}
	q := url.Values{}
	if paired != nil {
		if paired.PairID != "" {
			q.Set("pair_id", paired.PairID)
		}
		if paired.Kid != "" {
			q.Set("kid", paired.Kid)
		}
		if paired.UserID != "" {
			q.Set("user_id", paired.UserID)
		}
	}
	if includePeers {
		q.Set("include_peers", "1")
	}
	endpoint := base + "/api/browser/status"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(endpoint)
	if err != nil {
		return backendStatus{
			Usable:  false,
			Code:    "molt_not_running",
			Message: "The Molt app is not running on this computer.",
			Fix:     "Open the Molt app on this computer; Chrome reconnects automatically.",
		}, true
	}
	defer resp.Body.Close()

	// Backwards-compatibility with an older installed Molt backend that has
	// /api/health but predates /api/browser/status.
	if resp.StatusCode == http.StatusNotFound {
		hResp, hErr := client.Get(base + "/api/health")
		if hErr != nil {
			return backendStatus{
				Usable:  false,
				Code:    "molt_not_running",
				Message: "The Molt app is not running on this computer.",
				Fix:     "Open the Molt app on this computer; Chrome reconnects automatically.",
			}, true
		}
		_ = hResp.Body.Close()
		if paired != nil && paired.PairID != "" {
			return backendStatus{
				Usable:  true,
				Code:    "connected",
				Message: "Connected. Agents can use this browser.",
			}, true
		}
		return backendStatus{
			Usable:  false,
			Code:    "unpaired",
			Message: "Chrome is not connected to Molt.",
			Fix:     "In Chrome, open the Molt extension, click Connect, then click Allow in the Molt app.",
		}, true
	}

	var status backendStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return backendStatus{
			Usable:  false,
			Code:    "molt_unreachable",
			Message: "Could not read connection status from the Molt app.",
			Fix:     "Check that the Molt app is open on this computer.",
		}, true
	}
	return status, true
}

func (h *hostState) syncBackendStatus(force bool) {
	status := h.queryBackendStatus(false)

	// If Molt restarted while Chrome was waiting for Allow, re-arm the pending
	// connect request so the new Molt backend's `watch` receives it automatically.
	h.mu.Lock()
	if h.connect != nil && h.connect.delivered && time.Now().Before(h.connect.expiresAt) {
		if status.Code != "molt_not_running" && !status.PendingRequest && time.Since(h.connect.deliveredAt) > 3*time.Second {
			h.connect.delivered = false
			close(h.changed)
			h.changed = make(chan struct{})
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"type":   "backend_status",
		"status": status,
	})
	same := !force && bytes.Equal(h.lastStatus, payload)
	if !same {
		h.lastStatus = payload
	}
	h.mu.Unlock()

	if !same {
		_ = h.send(payload)
	}
}

func (h *hostState) send(msg []byte) error {
	if len(msg) > maxToExtension {
		return fmt.Errorf("request is %d bytes; the extension accepts at most 1 MB", len(msg))
	}
	h.outMu.Lock()
	defer h.outMu.Unlock()
	if err := binary.Write(h.out, binary.LittleEndian, uint32(len(msg))); err != nil {
		return err
	}
	_, err := h.out.Write(msg)
	return err
}

type cliRequest struct {
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params,omitempty"`
	Grant     string          `json:"grant,omitempty"`
	TimeoutMs int             `json:"timeout_ms,omitempty"`
}

func (h *hostState) serve(conn net.Conn) {
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req cliRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeLine(conn, errorResponse("", "bad_request", err.Error()))
		return
	}

	if req.Method == "hello" {
		h.mu.Lock()
		hello := h.hello
		h.mu.Unlock()
		if hello == nil {
			hello = []byte(`{}`)
		}
		writeLine(conn, fmt.Appendf(nil, `{"ok":true,"result":%s}`, hello))
		return
	}

	if req.Method == "backend_status" {
		status := h.queryBackendStatus(true)
		b, _ := json.Marshal(status)
		writeLine(conn, fmt.Appendf(nil, `{"ok":true,"result":%s}`, b))
		return
	}

	if req.Method == "next_connect" {
		timeout := time.Duration(req.TimeoutMs) * time.Millisecond
		if timeout <= 0 {
			timeout = defaultWatch
		}
		if connect := h.takeConnect(timeout); connect != nil {
			writeLine(conn, fmt.Appendf(nil, `{"ok":true,"result":{"request":%s}}`, connect))
		} else {
			writeLine(conn, []byte(`{"ok":true,"result":{}}`))
		}
		return
	}

	if req.Method == "connect_accept" || req.Method == "connect_deny" {
		h.mu.Lock()
		h.setConnect(nil)
		h.mu.Unlock()
	}

	h.mu.Lock()
	proto, connected := h.proto, h.hello != nil
	h.mu.Unlock()
	if !preAuthMethods[req.Method] && proto < minProtocol {
		if !connected {
			writeLine(conn, errorResponse("", "extension_not_ready", "the Molt extension has not said hello yet; retry in a moment"))
		} else {
			writeLine(conn, errorResponse("", "extension_outdated", fmt.Sprintf("the Molt Chrome extension is too old to check Molt auth; Molt expects v%s. Update it (molt-browser reload-extension picks up the unpacked build)", version)))
		}
		return
	}

	id := strconv.FormatInt(h.nextID.Add(1), 10)
	ch := make(chan json.RawMessage, 1)
	h.mu.Lock()
	h.waiting[id] = ch
	h.mu.Unlock()

	params := req.Params
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	out := map[string]any{"id": id, "method": req.Method, "params": params}
	if req.Grant != "" {
		out["grant"] = req.Grant
	}
	msg, _ := json.Marshal(out)
	// Never log the grant.
	log.Printf("-> %s %s", id, req.Method)
	if err := h.send(msg); err != nil {
		h.drop(id)
		writeLine(conn, errorResponse(id, "bridge_error", err.Error()))
		return
	}

	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	select {
	case resp := <-ch:
		writeLine(conn, resp)
		if req.Method == "connect_accept" || req.Method == "connect_deny" || req.Method == "unpair" {
			go h.syncBackendStatus(true)
		}
	case <-time.After(timeout):
		h.drop(id)
		writeLine(conn, errorResponse(id, "timeout", fmt.Sprintf("the extension did not answer %q within %s", req.Method, timeout)))
	}
}

func (h *hostState) drop(id string) {
	h.mu.Lock()
	delete(h.waiting, id)
	h.mu.Unlock()
}

func writeLine(conn net.Conn, b []byte) {
	conn.Write(append(b, '\n'))
}

func errorResponse(id, code, message string) []byte {
	b, _ := json.Marshal(map[string]any{
		"id": id, "ok": false,
		"error": map[string]string{"code": code, "message": message},
	})
	return b
}
