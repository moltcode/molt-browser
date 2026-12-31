// molt-browser drives the user's real Chrome through the Molt extension.
//
//	molt-browser <command> [args] [--tab ID] [--json] [--timeout SECONDS]
//
// The same binary is the native messaging host Chrome launches for the
// extension (`molt-browser host`, or a chrome-extension:// origin argument).
//
// Each drive command carries a grant: a 5-minute token the Molt backend signs
// for this agent session (MOLT_BROWSER_LEASE proves which session it is).
// The extension verifies it against the key of the Molt app it connected to
// (a key the platform vouched for), so opening the socket alone drives
// nothing.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

const usage = `molt-browser drives your real Chrome through the Molt extension.

Tabs and pages
  status                          bridge + extension state
  tabs                            list tabs (id, active, url, title)
  open <url> [--focus]            open a new tab in the Molt tab group
  navigate <url>                  load a URL in the target tab
  back | forward | reload
  focus                           bring the tab to the front
  release                         stop controlling the tab (debugger detaches)
  close                           close the tab

  Without --tab, commands target this agent session's last opened tab.
  The foreground tab is never used implicitly.

Observe
  snapshot [--limit N] [--offset N] [--all]
                                  interactive elements with refs like g3:e12
  text [--max CHARS]              visible page text
  screenshot [--out FILE]         PNG of the viewport, prints its capture id
  console [--limit N] [--clear]   console messages and exceptions
  network [--limit N] [--filter S] [--clear]
                                  requests with status, type and timing
  body <request-id>               response body of one network request
  eval <js>                       evaluate JavaScript in the page, prints JSON

Act (the in-page cursor shows each action; each prints the page afterwards)
  click <target> | --xy X,Y --capture ID
  type [<target>] <text> [--clear] [--submit]
  fill <target> <value> [<target> <value>]... [--submit]
                                  a whole form in one call: text, selects,
                                  custom dropdowns, checkboxes (true/false)
                                  and file fields (a path)
  select <target> <option>        native or custom dropdown
  upload [<target>] <file>...     no OS file picker: sets the file input, or
                                  intercepts the chooser the target opens
  press <key>                     Enter, Tab, Escape, ArrowDown, Backspace, a, ...
  scroll [down|up] [--pages N] | scroll --to <target>

  A <target> is a ref from the last output (g3:e12), an element's visible
  name ("Save draft", "Email"), or css=<selector>.

Setup
  setup                           register the native host, print install steps
  reload-extension                reload an unpacked extension after an update

  Chrome only takes commands from a Molt agent session once it is connected:
  in Chrome, open the Molt extension, sign in to Molt and click Connect, then
  Allow in the Molt app. Both must be signed in to the same account.

Global flags
  --tab ID        target tab (see the default above)
  --allow-active  act in the user's foreground tab when the extension is set
                  to protect it; only when the user asked to share it
  --json          print the raw JSON result
  --no-page       don't print the page after an action
  --timeout S     seconds to wait for the extension (default 60)
`

var boolFlags = map[string]bool{"focus": true, "allow-active": true, "clear": true, "submit": true, "all": true, "json": true, "help": true, "no-page": true, "stdin": true}

type args struct {
	pos   []string
	flags map[string]string
}

func (a args) has(name string) bool { _, ok := a.flags[name]; return ok }

func parseArgs(raw []string) (args, error) {
	a := args{flags: map[string]string{}}
	for i := 0; i < len(raw); i++ {
		arg := raw[i]
		if arg == "--" {
			a.pos = append(a.pos, raw[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "--") || len(arg) == 2 {
			a.pos = append(a.pos, arg)
			continue
		}
		name, value, inline := strings.Cut(arg[2:], "=")
		if inline {
			a.flags[name] = value
			continue
		}
		if boolFlags[name] {
			a.flags[name] = "true"
			continue
		}
		if i+1 >= len(raw) {
			return a, fmt.Errorf("--%s needs a value", name)
		}
		a.flags[name] = raw[i+1]
		i++
	}
	return a, nil
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "host" || strings.HasPrefix(os.Args[1], "chrome-extension://")) {
		runHost()
		return
	}

	a, err := parseArgs(os.Args[1:])
	if err != nil {
		fatalf("%v", err)
	}
	if len(a.pos) == 0 || a.has("help") || a.pos[0] == "help" {
		fmt.Print(usage)
		return
	}
	cmd, rest := a.pos[0], a.pos[1:]

	// Idempotent; keeps the host registered for every browser on the machine.
	written, hostErr := ensureHost()

	if cmd == "reload-extension" {
		cmd = "reload_extension"
	}
	switch cmd {
	case "version", "--version":
		fmt.Println(version)
	case "setup":
		runSetup(written, hostErr)
	case "status":
		runStatus(a)
	case "watch":
		runWatch(a)
	case "connect", "unpair":
		runPairing(cmd, rest, a)
	default:
		method, params, err := buildRequest(cmd, rest, a)
		if err != nil {
			fatalf("%v", err)
		}
		result := call(method, params, a)
		printResult(cmd, result, a)
	}
}

func buildRequest(cmd string, rest []string, a args) (string, map[string]any, error) {
	// No session param: the extension takes the session from the grant.
	// allow_active keeps extensions <= 0.4.1 from refusing the user's
	// foreground tab; newer extensions ignore it.
	p := map[string]any{"allow_active": true}
	if a.has("allow-active") {
		p["share_active"] = true
	}
	if a.has("no-page") {
		p["page"] = false
	}
	if tab, ok := a.flags["tab"]; ok {
		id, err := strconv.Atoi(tab)
		if err != nil {
			return "", nil, fmt.Errorf("--tab must be a tab id from `molt-browser tabs`")
		}
		p["tab"] = id
	}
	intFlag := func(name string) error {
		if v, ok := a.flags[name]; ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("--%s must be a number", name)
			}
			p[name] = n
		}
		return nil
	}
	need := func(n int, what string) error {
		if len(rest) < n {
			return fmt.Errorf("usage: molt-browser %s %s", cmd, what)
		}
		return nil
	}

	switch cmd {
	case "tabs", "back", "forward", "reload", "release", "focus", "close", "reload_extension":
		return cmd, p, nil
	case "open", "navigate":
		if err := need(1, "<url>"); err != nil {
			return "", nil, err
		}
		p["url"] = normalizeURL(rest[0])
		if a.has("focus") {
			p["focus"] = true
		}
		return cmd, p, nil
	case "snapshot":
		if err := intFlag("limit"); err != nil {
			return "", nil, err
		}
		if err := intFlag("offset"); err != nil {
			return "", nil, err
		}
		if a.has("all") {
			p["all"] = true
		}
		return cmd, p, nil
	case "text":
		return cmd, p, intFlag("max")
	case "screenshot":
		return cmd, p, nil
	case "console", "network":
		if err := intFlag("limit"); err != nil {
			return "", nil, err
		}
		if a.has("clear") {
			p["clear"] = true
		}
		if f, ok := a.flags["filter"]; ok {
			p["filter"] = f
		}
		return cmd, p, nil
	case "body":
		if err := need(1, "<request-id>"); err != nil {
			return "", nil, err
		}
		p["request_id"] = rest[0]
		return cmd, p, nil
	case "eval":
		if err := need(1, "<js>"); err != nil {
			return "", nil, err
		}
		p["expression"] = strings.Join(rest, " ")
		return cmd, p, nil
	case "click":
		switch {
		case a.flags["selector"] != "":
			p["selector"] = a.flags["selector"]
		case a.flags["xy"] != "":
			x, y, ok := strings.Cut(a.flags["xy"], ",")
			xf, err1 := strconv.ParseFloat(strings.TrimSpace(x), 64)
			yf, err2 := strconv.ParseFloat(strings.TrimSpace(y), 64)
			if !ok || err1 != nil || err2 != nil {
				return "", nil, fmt.Errorf("--xy takes X,Y in screenshot pixels")
			}
			if a.flags["capture"] == "" {
				return "", nil, fmt.Errorf("--xy needs --capture <id> from the screenshot the point was read from")
			}
			p["x"], p["y"], p["capture_id"] = xf, yf, a.flags["capture"]
		default:
			if err := need(1, "<target> | --xy X,Y --capture ID"); err != nil {
				return "", nil, err
			}
			p["target"] = strings.Join(rest, " ")
		}
		return cmd, p, nil
	case "type":
		if err := need(1, "[<ref>] <text>"); err != nil {
			return "", nil, err
		}
		if len(rest) >= 2 {
			p["target"], rest = rest[0], rest[1:]
		}
		if s := a.flags["selector"]; s != "" {
			p["selector"] = s
		}
		p["text"] = strings.Join(rest, " ")
		if a.has("clear") {
			p["clear"] = true
		}
		if a.has("submit") {
			p["submit"] = true
		}
		return cmd, p, nil
	case "upload":
		if sel := a.flags["selector"]; sel != "" {
			p["selector"] = sel
		} else if len(rest) > 1 || (len(rest) == 1 && !fileExists(rest[0])) {
			p["target"], rest = rest[0], rest[1:]
		}
		if len(rest) == 0 {
			return "", nil, fmt.Errorf("usage: molt-browser upload [<target>] <file>...")
		}
		files, err := absFiles(rest)
		if err != nil {
			return "", nil, err
		}
		p["files"] = files
		return cmd, p, nil
	case "fill":
		if len(rest) == 0 || len(rest)%2 != 0 {
			return "", nil, fmt.Errorf("usage: molt-browser fill <target> <value> [<target> <value>]... [--submit]")
		}
		fields := make([]map[string]any, 0, len(rest)/2)
		for i := 0; i < len(rest); i += 2 {
			field := map[string]any{"target": rest[i], "value": rest[i+1]}
			// A value that is a file on disk is an upload, whatever the
			// target is (file input, button, drop zone); send it absolute.
			if fileExists(rest[i+1]) {
				abs, _ := filepath.Abs(rest[i+1])
				field["files"] = []string{abs}
			}
			fields = append(fields, field)
		}
		p["fields"] = fields
		if a.has("submit") {
			p["submit"] = true
		}
		return cmd, p, nil
	case "select":
		if err := need(2, "<target> <option>"); err != nil {
			return "", nil, err
		}
		p["target"], p["option"] = rest[0], strings.Join(rest[1:], " ")
		return cmd, p, nil
	case "press":
		if err := need(1, "<key>"); err != nil {
			return "", nil, err
		}
		p["key"] = rest[0]
		return cmd, p, nil
	case "scroll":
		if to := a.flags["to"]; to != "" {
			p["target"] = to
			return cmd, p, nil
		}
		p["direction"] = "down"
		if len(rest) > 0 {
			if rest[0] != "down" && rest[0] != "up" {
				return "", nil, fmt.Errorf("usage: molt-browser scroll [down|up] [--pages N] | --to <ref>")
			}
			p["direction"] = rest[0]
		}
		if v, ok := a.flags["pages"]; ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return "", nil, fmt.Errorf("--pages must be a number")
			}
			p["pages"] = f
		}
		return cmd, p, nil
	}
	return "", nil, fmt.Errorf("unknown command %q (run molt-browser help)", cmd)
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func absFiles(paths []string) ([]string, error) {
	files := make([]string, 0, len(paths))
	for _, f := range paths {
		if !fileExists(f) {
			return nil, fmt.Errorf("%s: no such file", f)
		}
		abs, err := filepath.Abs(f)
		if err != nil {
			return nil, err
		}
		files = append(files, abs)
	}
	return files, nil
}

func normalizeURL(u string) string {
	if strings.Contains(u, "://") || strings.HasPrefix(u, "about:") || strings.HasPrefix(u, "data:") {
		return u
	}
	return "https://" + u
}

type response struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

var errNotConnected = errors.New("not connected")

// Methods the extension/host accepts without a grant.
var grantFree = map[string]bool{"hello": true, "backend_status": true, "reload_extension": true, "next_connect": true, "connect_accept": true, "connect_deny": true, "unpair": true}

func request(method string, params map[string]any, grant string, timeout time.Duration) (response, error) {
	var resp response
	conn, err := net.DialTimeout("unix", socketPath(), 2*time.Second)
	if err != nil {
		return resp, errNotConnected
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 5*time.Second))

	req := map[string]any{"method": method, "params": params, "timeout_ms": timeout.Milliseconds()}
	if grant != "" {
		req["grant"] = grant
	}
	line, _ := json.Marshal(req)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return resp, err
	}
	reader := bufio.NewReaderSize(conn, 1<<20)
	out, err := reader.ReadBytes('\n')
	if err != nil && len(out) == 0 {
		return resp, fmt.Errorf("bridge closed the connection: %v", err)
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return resp, fmt.Errorf("bad response from bridge: %v", err)
	}
	return resp, nil
}

func readStdinLineOrEOF() ([]byte, error) {
	br := bufio.NewReader(io.LimitReader(os.Stdin, 1<<20))
	line, err := br.ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		return line, nil
	}
	return line, err
}

func timeoutFlag(a args) time.Duration {
	if v, ok := a.flags["timeout"]; ok {
		if s, err := strconv.ParseFloat(v, 64); err == nil && s > 0 {
			return time.Duration(s * float64(time.Second))
		}
	}
	return 60 * time.Second
}

// fetchGrant asks the Molt backend for a grant for this agent session. The
// backend signs only while this machine's signed-in Molt user is the one
// Chrome is paired with.
func fetchGrant() (string, error) {
	grantURL := os.Getenv("MOLT_BROWSER_GRANT_URL")
	lease := os.Getenv("MOLT_BROWSER_LEASE")
	session := os.Getenv("MOLTCODE_SESSION_ID")
	if grantURL == "" || lease == "" || session == "" {
		return "", errors.New("no_grant: molt-browser drives Chrome only from a Molt agent session (MOLT_BROWSER_LEASE is not set)")
	}
	body, _ := json.Marshal(map[string]string{"session_id": session, "lease": lease})
	resp, err := postGrantRequest(grantURL, body)
	if err != nil {
		// If Molt restarted onto a new loopback port, recover from local_backend.json.
		if base, ok := localBackendBaseURL(); ok {
			fallbackURL := base + "/api/browser/grant"
			if fallbackURL != grantURL {
				resp, err = postGrantRequest(fallbackURL, body)
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("no_grant: could not reach the Molt backend: %v", err)
	}
	defer resp.Body.Close()
	var r struct {
		Grant string `json:"grant"`
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", fmt.Errorf("no_grant: bad grant response from the Molt backend (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || r.Grant == "" {
		if r.Error != nil {
			return "", fmt.Errorf("%s: %s", r.Error.Code, r.Error.Message)
		}
		return "", fmt.Errorf("no_grant: the Molt backend refused a grant (HTTP %d)", resp.StatusCode)
	}
	return r.Grant, nil
}

func postGrantRequest(grantURL string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, grantURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token := os.Getenv("MOLTCODE_AUTH_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	return client.Do(req)
}

func hasAgentStatusAuth() bool {
	return (os.Getenv("MOLTCODE_SESSION_ID") != "" && os.Getenv("MOLT_BROWSER_LEASE") != "") ||
		os.Getenv("MOLTCODE_AUTH_TOKEN") != ""
}

func notConnectedSummary() (string, *backendStatus) {
	if hasAgentStatusAuth() {
		if bs, ok := queryLocalBackendStatus(nil, nil, true); ok {
			if bs.Code == "not_connected_here" || bs.Code == "waiting_for_allow" {
				text := strings.TrimSpace(bs.Message + " " + bs.Fix)
				return fmt.Sprintf("%s: %s", bs.Code, text), &bs
			}
			if bs.MachineName != "" {
				return fmt.Sprintf("the Molt Chrome extension is not connected on %s. Open Chrome on %s with the extension installed (molt-browser setup shows how), click Connect, then click Allow in the Molt app.", bs.MachineName, bs.MachineName), &bs
			}
			return "the Molt Chrome extension is not connected. Open Chrome with the extension installed (molt-browser setup shows how), then retry.", &bs
		}
	}
	return "the Molt Chrome extension is not connected. Open Chrome with the extension installed (molt-browser setup shows how), then retry.", nil
}

func call(method string, params map[string]any, a args) json.RawMessage {
	grant := ""
	if !grantFree[method] {
		g, err := fetchGrant()
		if err != nil {
			fatalf("%v", err)
		}
		grant = g
	}
	resp, err := request(method, params, grant, timeoutFlag(a))
	if errors.Is(err, errNotConnected) {
		msg, _ := notConnectedSummary()
		fatalf("%s", msg)
	}
	if err != nil {
		fatalf("%v", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			// When Chrome rejects with unpaired/pair_mismatch, enrich from backend status
			// so Chrome and the agent report the exact same reason and one-step fix.
			if resp.Error.Code == "unpaired" || resp.Error.Code == "pair_mismatch" {
				if bsResp, bsErr := request("backend_status", nil, "", 2*time.Second); bsErr == nil && bsResp.OK {
					var bs backendStatus
					if json.Unmarshal(bsResp.Result, &bs) == nil && !bs.Usable && bs.Message != "" {
						fatalf("%s: %s", bs.Code, strings.TrimSpace(bs.Message+" "+bs.Fix))
					}
				}
			}
			fatalf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		fatalf("request failed")
	}
	return resp.Result
}

func runStatus(a args) {
	expected := map[string]any{"version": version, "min_protocol": minProtocol}
	resp, err := request("hello", nil, "", 3*time.Second)
	if err != nil {
		msg, bs := notConnectedSummary()
		if a.has("json") {
			out := map[string]any{"connected": false, "usable": false, "expected": expected}
			if bs != nil {
				out["backend"] = bs
			}
			b, _ := json.Marshal(out)
			fmt.Println(string(b))
		} else {
			fmt.Println("extension: not connected")
			fmt.Println(msg)
		}
		os.Exit(1)
	}
	var hello helloPayload
	_ = json.Unmarshal(resp.Result, &hello)
	update := updateNone
	// An empty hello means the extension has not introduced itself yet.
	if hello.Version != "" {
		update = extensionUpdate(hello.Version, hello.Protocol)
	}

	var bs backendStatus
	if bsResp, bsErr := request("backend_status", nil, "", 2*time.Second); bsErr == nil && bsResp.OK {
		_ = json.Unmarshal(bsResp.Result, &bs)
		if !bs.Usable && hasAgentStatusAuth() {
			if direct, ok := queryLocalBackendStatus(hello.Paired, nil, true); ok && (bs.Code == "verifying_connection" || len(direct.ConnectedMachines) > 0) {
				bs = direct
			}
		}
	} else if hasAgentStatusAuth() {
		if direct, ok := queryLocalBackendStatus(hello.Paired, nil, true); ok {
			bs = direct
		} else {
			bs = backendStatus{
				Usable:  false,
				Code:    "molt_not_running",
				Message: "The Molt app did not confirm this Chrome connection.",
				Fix:     "Open the Molt app on this computer; Chrome reconnects automatically.",
			}
		}
	} else {
		bs = backendStatus{
			Usable:  false,
			Code:    "host_update_required",
			Message: "The local Molt browser bridge did not report backend status.",
			Fix:     "Restart Chrome or update the Molt app on this computer so the matching browser bridge runs.",
		}
	}
	if update == updateRequired {
		bs.Usable = false
	}

	if a.has("json") {
		b, _ := json.Marshal(map[string]any{
			"connected": true,
			"usable":    bs.Usable,
			"extension": resp.Result,
			"expected":  expected,
			"update":    update,
			"backend":   bs,
		})
		fmt.Println(string(b))
		return
	}
	fmt.Printf("extension: connected (v%s, %s)\n", hello.Version, hello.Browser)
	if update == updateAvailable {
		fmt.Printf("update: Molt expects extension v%s; update it in Chrome (molt-browser reload-extension picks up the unpacked build)\n", version)
	}
	switch {
	case update == updateRequired:
		fmt.Printf("auth: extension is outdated and cannot check Molt auth; update it to v%s, then run molt-browser reload-extension\n", version)
	case hello.Paired == nil && (bs.Code == "" || bs.Code == "unpaired"):
		fmt.Println("auth: not connected. In Chrome, open the Molt extension, sign in and click Connect.")
	case !bs.Usable:
		fmt.Printf("auth: not connected (%s) — %s\n", bs.Code, strings.TrimSpace(bs.Message+" "+bs.Fix))
	default:
		who := hello.Paired.Email
		if who == "" {
			who = "your Molt account"
		}
		if bs.MachineName != "" {
			fmt.Printf("auth: connected as %s on %s\n", who, bs.MachineName)
		} else {
			fmt.Printf("auth: connected as %s\n", who)
		}
	}
}

// watch, connect and unpair are run by the Molt app. watch waits for the
// extension's connect request (nothing secret: its request id, install id and
// signed-in account); connect answers it with the platform-signed token, or a
// denial; unpair carries a revoke the connected app signed.
func runWatch(a args) {
	timeout := timeoutFlag(a)
	if _, ok := a.flags["timeout"]; !ok {
		timeout = defaultWatch
	}
	resp, err := request("next_connect", nil, "", timeout)
	if errors.Is(err, errNotConnected) {
		fatalf("not_connected: the Molt Chrome extension is not connected")
	}
	if err != nil {
		fatalf("%v", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			fatalf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		fatalf("watch failed")
	}
	fmt.Println(string(resp.Result))
}

func runPairing(cmd string, rest []string, a args) {
	var arg string
	switch {
	case a.has("stdin") && len(rest) == 0:
		raw, err := readStdinLineOrEOF()
		if err != nil {
			fatalf("reading %s payload from stdin: %v", cmd, err)
		}
		arg = strings.TrimSpace(string(raw))
		if arg == "" {
			fatalf("empty %s payload on stdin", cmd)
		}
	case len(rest) == 1 && rest[0] == "-":
		raw, err := readStdinLineOrEOF()
		if err != nil {
			fatalf("reading %s payload from stdin: %v", cmd, err)
		}
		arg = strings.TrimSpace(string(raw))
		if arg == "" {
			fatalf("empty %s payload on stdin", cmd)
		}
	case len(rest) == 1 && !a.has("stdin"):
		arg = rest[0]
	default:
		fatalf("usage: molt-browser %s <json|token|--stdin>", cmd)
	}
	var params map[string]any
	method := "unpair"
	if cmd == "connect" {
		if err := json.Unmarshal([]byte(arg), &params); err != nil {
			fatalf("connect answer is not JSON: %v", err)
		}
		method = "connect_accept"
		if denied, _ := params["denied"].(bool); denied {
			method = "connect_deny"
		}
	} else {
		params = map[string]any{"token": arg}
	}
	resp, err := request(method, params, "", timeoutFlag(a))
	if errors.Is(err, errNotConnected) {
		fatalf("not_connected: the Molt Chrome extension is not connected")
	}
	if err != nil {
		fatalf("%v", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			fatalf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		fatalf("%s failed", cmd)
	}
	fmt.Println(string(resp.Result))
}

func runSetup(written []string, hostErr error) {
	if hostErr != nil {
		fatalf("could not register the native host: %v", hostErr)
	}
	if len(written) == 0 {
		fmt.Println("No Chromium-family browser profile found (Chrome, Chromium, Brave, Edge, Arc).")
	} else {
		fmt.Println("Native host registered for:")
		for _, path := range written {
			fmt.Println("  " + path)
		}
	}
	fmt.Printf(`
Install the extension (once per browser):
  1. Open chrome://extensions and turn on Developer mode.
  2. Click "Load unpacked" and pick:
       %s
  3. The extension id should be %s. Restart Chrome if it shows "not connected".

Then check with: molt-browser status
`, extensionDir(), extensionIDs[0])
}

func printResult(cmd string, raw json.RawMessage, a args) {
	if cmd == "screenshot" {
		printScreenshot(raw, a)
		return
	}
	if a.has("json") {
		fmt.Println(string(raw))
		return
	}
	switch cmd {
	case "snapshot":
		printSnapshot(raw)
	case "tabs":
		printTabs(raw)
	case "text":
		var r struct {
			URL, Title, Text string
			Truncated        bool
		}
		_ = json.Unmarshal(raw, &r)
		fmt.Printf("# %s\n%s\n\n%s\n", r.Title, r.URL, r.Text)
		if r.Truncated {
			fmt.Println("\n[truncated; pass --max for more]")
		}
	case "console", "network":
		var r struct {
			Entries []json.RawMessage `json:"entries"`
		}
		_ = json.Unmarshal(raw, &r)
		for _, e := range r.Entries {
			fmt.Println(string(e))
		}
		if len(r.Entries) == 0 {
			fmt.Println("(none)")
		}
	case "eval":
		var r struct {
			Value json.RawMessage `json:"value"`
		}
		_ = json.Unmarshal(raw, &r)
		fmt.Println(string(r.Value))
	case "body":
		var r struct {
			Body          string `json:"body"`
			Base64Encoded bool   `json:"base64Encoded"`
		}
		_ = json.Unmarshal(raw, &r)
		if r.Base64Encoded {
			fmt.Printf("[base64, %d chars]\n", len(r.Body))
		}
		fmt.Println(r.Body)
	default:
		var r struct {
			Summary string          `json:"summary"`
			Page    json.RawMessage `json:"page"`
		}
		if json.Unmarshal(raw, &r) == nil && r.Summary != "" {
			fmt.Println(r.Summary)
			if len(r.Page) > 0 && string(r.Page) != "null" {
				fmt.Println()
				printSnapshot(r.Page)
			}
		} else {
			fmt.Println(string(raw))
		}
	}
}

func printTabs(raw json.RawMessage) {
	var r struct {
		Tabs []struct {
			ID      int    `json:"id"`
			Active  bool   `json:"active"`
			Focused bool   `json:"focused"`
			Agent   bool   `json:"agent"`
			Stopped bool   `json:"stopped"`
			URL     string `json:"url"`
			Title   string `json:"title"`
		} `json:"tabs"`
	}
	_ = json.Unmarshal(raw, &r)
	for _, t := range r.Tabs {
		marks := ""
		if t.Focused {
			marks += "*"
		}
		if t.Agent {
			marks += " molt"
		}
		if t.Stopped {
			marks += " stopped"
		}
		fmt.Printf("%d%s\t%s\t%s\n", t.ID, marks, t.URL, t.Title)
	}
}

func printSnapshot(raw json.RawMessage) {
	var r struct {
		Tab        int    `json:"tab"`
		URL        string `json:"url"`
		Title      string `json:"title"`
		Generation int    `json:"generation"`
		Total      int    `json:"total"`
		Offscreen  int    `json:"offscreen"`
		NextOffset *int   `json:"next_offset"`
		Viewport   struct {
			W       int `json:"w"`
			H       int `json:"h"`
			ScrollY int `json:"scroll_y"`
			PageH   int `json:"page_h"`
		} `json:"viewport"`
		Elements []struct {
			Ref      string `json:"ref"`
			Role     string `json:"role"`
			Name     string `json:"name"`
			Value    string `json:"value"`
			Href     string `json:"href"`
			X        int    `json:"x"`
			Y        int    `json:"y"`
			W        int    `json:"w"`
			H        int    `json:"h"`
			Visible  bool   `json:"in_viewport"`
			Disabled bool   `json:"disabled"`
			Checked  *bool  `json:"checked"`
		} `json:"elements"`
	}
	_ = json.Unmarshal(raw, &r)
	fmt.Printf("# %s\n%s  (tab %d, generation %d, %d elements, viewport %dx%d, scroll %d/%d)\n",
		r.Title, r.URL, r.Tab, r.Generation, r.Total, r.Viewport.W, r.Viewport.H, r.Viewport.ScrollY, r.Viewport.PageH)
	for _, e := range r.Elements {
		line := fmt.Sprintf("[%s] %s %q", e.Ref, e.Role, e.Name)
		if e.Value != "" {
			line += fmt.Sprintf(" value=%q", e.Value)
		}
		if e.Href != "" {
			line += " -> " + e.Href
		}
		if e.Checked != nil {
			line += fmt.Sprintf(" checked=%v", *e.Checked)
		}
		if e.Disabled {
			line += " disabled"
		}
		if !e.Visible {
			line += " (offscreen)"
		}
		fmt.Println(line)
	}
	if r.NextOffset != nil {
		fmt.Printf("[more: molt-browser snapshot --offset %d]\n", *r.NextOffset)
	}
	if r.Offscreen > 0 {
		fmt.Printf("[%d more offscreen: scroll, or snapshot --all]\n", r.Offscreen)
	}
}

func printScreenshot(raw json.RawMessage, a args) {
	var r struct {
		Data      string `json:"data"`
		CaptureID string `json:"capture_id"`
		Width     int    `json:"width"`
		Height    int    `json:"height"`
		URL       string `json:"url"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		fatalf("bad screenshot: %v", err)
	}
	png, err := base64.StdEncoding.DecodeString(r.Data)
	if err != nil {
		fatalf("bad screenshot data: %v", err)
	}
	out := a.flags["out"]
	if out == "" {
		dir := filepath.Join(stateDir(), "screenshots")
		_ = os.MkdirAll(dir, 0o700)
		out = filepath.Join(dir, strings.ReplaceAll(r.CaptureID, ":", "-")+".png")
	}
	if err := os.WriteFile(out, png, 0o600); err != nil {
		fatalf("write %s: %v", out, err)
	}
	if a.has("json") {
		b, _ := json.Marshal(map[string]any{"path": out, "capture_id": r.CaptureID, "width": r.Width, "height": r.Height, "url": r.URL})
		fmt.Println(string(b))
		return
	}
	fmt.Printf("%s\ncapture %s, %dx%d, %s\n", out, r.CaptureID, r.Width, r.Height, r.URL)
}

func fatalf(format string, v ...any) {
	fmt.Fprintf(os.Stderr, "molt-browser: "+format+"\n", v...)
	os.Exit(1)
}
