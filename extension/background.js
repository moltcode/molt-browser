// Molt Code browser bridge: service worker.
//
// Molt agents call the molt-browser CLI, which talks to the native messaging
// host over a private unix socket; the host forwards each request here as
// {id, method, params}. Actions go through chrome.debugger (trusted input that
// works in background tabs), page reads go through chrome.scripting in the
// extension's isolated world, and overlay.js draws the agent cursor, the
// glow border and the Stop pill.
//
// Nothing runs without auth: the extension signs in to Molt, connects to the
// Molt app on this computer through a platform-verified token (auth.js), and
// drive methods need a grant signed by that app. The session a grant names is
// the only owner tab scoping ever sees.

import { AuthError, PLATFORM_URL, PROTOCOL, VERIFIED, checkConnection, sameId, verifyGrant, verifyRevoke } from "./auth.js";
import { RENEW_BEFORE, authClient, authConfig, idbStore } from "./molt-auth.js";
import { extensionUpdate } from "./update.js";

const HOST = "com.moltcode.browser";
const VERSION = chrome.runtime.getManifest().version;
// Debugging attaches on an agent's first action and detaches this long after
// its last one, so Chrome's "debugging this browser" bar only shows while an
// agent is working.
const IDLE_MS = 15 * 1000;
const RING = 500;

let port = null;
let bridge = { connected: false, error: null, hostVersion: null, minProtocol: null, supportsProof: false };
let backendStatus = null;
let pairingEpoch = 1;
let lastStatusSeq = 0;
let reconnectTimer = null;
let reconnectAttempt = 0;
const RECONNECT_DELAYS_MS = [500, 1000, 2000, 5000];
// Chrome holds a downloaded update while the service worker lives, and the
// native port keeps it alive; it is applied once no agent is mid-action.
let updatePending = false;
// Unpacked builds update by reloading from disk; store builds by an update
// check against the Chrome Web Store.
const unpacked = chrome.management
  .getSelf()
  .then((self) => self.installType === "development")
  .catch(() => false);

// tabId -> { console: [], network: Map, captures: Map, lastCapture, cursor, lastUsed }
const sessions = new Map();
const allowActive = new Map();
// Popup setting, off by default: refuse the tab the user is looking at.
let protectForeground = false;
// Tabs where the user pressed Stop (or cancelled the debugger bar).
let stopped = new Set();
// Each Molt session keeps its own tab. A single browser-wide default lets one
// agent's `open` silently redirect another agent's next click.
let agentTabs = {};
let tabOwners = {};
// The Molt app + user this browser answers to (auth.js), and this profile's
// install id, which every grant must name.
let pairing = null;
let installId = null;
// This browser's own Molt sign-in: { token, expires_at, user, auth? }. The
// token is good only for the platform's browser verify API: the platform's
// extension token, or (`auth: true`) the one Molt Auth issued this browser's
// device (molt-auth.js) for an account the platform sends there.
let account = null;
// Molt Auth (molt-auth.js). A build that carries auth (`make dist` writes its
// edge and pins from apps.env) signs in there from the first screen; one
// without stays dormant until the platform answers the sign-in with 403
// auth_required. `authRequired`: it did, and this browser has not signed in
// there yet. `authSession`: the auth session this browser signed in with
// ({ sid, user_id, device_id, email }, no tokens), for sign-out.
// `authSignIn`: the sign-in waiting in a tab ({ id, url, code, interval,
// deadline }); `code` is the app code auth's page asks for (S279).
let authRequired = false;
let authSession = null;
let authSignIn = null;
let authError = null;
const authStore = idbStore();
// The connect request waiting for the user's Allow in the Molt app, or the
// last one's outcome: { request_id, state: "waiting" | "verifying" | "failed", error }.
let connecting = null;
const CONNECT_TTL_MS = 2 * 60 * 1000;
// Set when the platform said the app's connect token names another Chrome
// install: the connection here is stale and the popup asks to connect again
// until a pairing succeeds. The sign-in stays.
let reconnect = false;

const ready = Promise.all([
  chrome.storage.session.get(["stopped", "agentTabs", "tabOwners", "authSignIn"]).then((saved) => {
    stopped = new Set(saved.stopped || []);
    agentTabs = saved.agentTabs || {};
    tabOwners = saved.tabOwners || {};
    // A sign-in at Molt Auth outlives a service worker restart.
    if (saved.authSignIn?.deadline > Date.now() / 1000) authSignIn = saved.authSignIn;
  }),
  chrome.storage.local.get(["pairing", "installId", "account", "protectForeground", "reconnect", "authRequired", "authSession"]).then(async (saved) => {
    protectForeground = !!saved.protectForeground;
    pairing = saved.pairing || null;
    account = saved.account || null;
    reconnect = saved.reconnect === true;
    authRequired = saved.authRequired === true;
    authSession = saved.authSession || null;
    // 0.3.0 paired locally, without the platform; that pairing no longer counts.
    if (pairing && pairing.verified !== VERIFIED) {
      pairing = null;
      await chrome.storage.local.remove("pairing");
    }
    // An expired auth token is asked again before its next use; any other
    // expired sign-in is gone.
    if (account && !(account.expires_at > Date.now() / 1000) && !(account.auth && authSession)) {
      account = null;
      await chrome.storage.local.remove("account");
    }
    installId = saved.installId;
    if (!installId) {
      installId = crypto.randomUUID();
      await chrome.storage.local.set({ installId });
    }
  }),
]);

// A sign-in at Molt Auth that was waiting when the service worker stopped
// goes on polling.
ready.then(() => {
  if (authSignIn) scheduleAuthPoll(authSignIn.id);
});

// Sign-in and sign-out in another extension page land here too.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && Object.hasOwn(changes, "account")) account = changes.account.newValue || null;
  if (area === "local" && Object.hasOwn(changes, "protectForeground")) protectForeground = !!changes.protectForeground.newValue;
});

function persist() {
  chrome.storage.session.set({ stopped: [...stopped], agentTabs, tabOwners });
}

// ---------------------------------------------------------------------------
// Native bridge
// ---------------------------------------------------------------------------

function connect() {
  if (port) return;
  clearTimeout(reconnectTimer);
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener(onHostMessage);
  port.onDisconnect.addListener(() => {
    pairingEpoch += 1;
    lastStatusSeq = 0;
    bridge = { connected: false, error: chrome.runtime.lastError?.message || "bridge closed", hostVersion: null, minProtocol: null, supportsProof: false };
    backendStatus = null;
    port = null;
    showUpdate();
    if (connecting?.state === "waiting") connecting = { ...connecting, state: "failed", error: "The Molt app bridge closed; try again." };
    const delay = RECONNECT_DELAYS_MS[Math.min(reconnectAttempt++, RECONNECT_DELAYS_MS.length - 1)];
    reconnectTimer = setTimeout(connect, delay);
  });
  sendHello();
}

// No secrets in `hello`: shipped <= 0.4.5 hosts log the raw `hello` message,
// so `hello` carries only public pairing identifiers. Pairing proof material
// is sent separately in `sendPairingProof()` ONLY after the host's `ready`
// message advertises `pairing_proof_v1`.
function sendHello() {
  ready.then(() => {
    port?.postMessage({
      type: "hello",
      version: VERSION,
      protocol: PROTOCOL,
      browser: browserName(),
      paired: pairing && {
        pair_id: pairing.pair_id,
        kid: pairing.kid,
        user_id: pairing.user_id,
        email: pairing.email,
      },
    });
  });
}

function sendPairingProof() {
  ready.then(() => {
    if (!port || !bridge.connected || !bridge.supportsProof) return;
    port.postMessage({
      type: "pairing_proof",
      epoch: pairingEpoch,
      paired: pairing && {
        pair_id: pairing.pair_id,
        kid: pairing.kid,
        public_key: pairing.public_key || null,
        browser_install_id: pairing.browser_install_id || null,
        status_token: pairing.status_token || null,
        user_id: pairing.user_id,
      },
    });
  });
}

function setLegacyHostStatus() {
  backendStatus = {
    usable: false,
    code: "host_update_required",
    message: "The local Molt browser bridge needs an update.",
    fix: "Open or update the Molt desktop app on this computer so it installs the matching browser bridge.",
    epoch: pairingEpoch,
    pair_id: pairing?.pair_id || null,
  };
}

function browserName() {
  const brands = navigator.userAgentData?.brands?.map((b) => `${b.brand} ${b.version}`) || [];
  return brands.find((b) => !/Not.A.Brand|Chromium/.test(b)) || brands[0] || "Chromium";
}

async function onHostMessage(msg) {
  if (msg.type === "ready") {
    reconnectAttempt = 0;
    const supportsProof = Array.isArray(msg.capabilities) && msg.capabilities.includes("pairing_proof_v1");
    bridge = {
      connected: true,
      error: null,
      hostVersion: msg.version,
      minProtocol: msg.min_protocol ?? null,
      supportsProof,
    };
    if (supportsProof) {
      backendStatus = null;
      lastStatusSeq = 0;
      sendPairingProof();
    } else {
      setLegacyHostStatus();
    }
    showUpdate();
    return;
  }
  if (msg.type === "backend_status") {
    await ready;
    if (!bridge.supportsProof) return;
    if (msg.epoch !== pairingEpoch) return;
    const currentPairId = pairing?.pair_id || null;
    const messagePairId = msg.pair_id || null;
    if (messagePairId !== currentPairId) return;
    if (typeof msg.seq === "number" && msg.seq > 0) {
      if (msg.seq < lastStatusSeq) return;
      lastStatusSeq = msg.seq;
    }
    backendStatus = msg.status
      ? { ...msg.status, epoch: msg.epoch, pair_id: messagePairId }
      : null;
    showUpdate();
    return;
  }
  const { id, method, params, grant } = msg;
  let reply;
  try {
    await ready;
    let result;
    if (Object.hasOwn(control, method)) {
      result = await control[method](params || {});
    } else {
      if (!Object.hasOwn(handlers, method)) fail("unknown_method", `unknown method ${method}`);
      const claims = await verifyGrant(grant, pairing);
      // Tab ownership comes from the signed session, never from params.
      result = await handlers[method]({ ...(params || {}), session: claims.session_id });
    }
    reply = { id, ok: true, result };
  } catch (e) {
    reply = { id, ok: false, error: { code: e.code || "error", message: e.message || String(e) } };
  }
  port?.postMessage(reply);
}

function wakeBridge() {
  if (!port) connect();
  else port.postMessage({ type: "check_status" });
}

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
chrome.windows?.onFocusChanged?.addListener(wakeBridge);
chrome.tabs?.onActivated?.addListener(wakeBridge);
// Chrome Web Store builds clamp alarms below 1 minute; pair a valid 1-minute
// alarm with fast backoff timers and window/tab wake listeners for sleep/wake.
chrome.alarms.create("molt-reconnect", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== "molt-reconnect") return;
  wakeBridge();
  applyPendingUpdate();
});
chrome.runtime.onUpdateAvailable.addListener(() => {
  updatePending = true;
  applyPendingUpdate();
});
connect();

// ---------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------

const currentUpdate = () => extensionUpdate(bridge, { version: VERSION, protocol: PROTOCOL });

// A "!" on the toolbar icon when the Molt app expects a newer build: red when
// the bridge refuses this one, amber when it still works.
function showUpdate() {
  const update = currentUpdate();
  if (update) {
    const required = update.state === "required";
    chrome.action.setBadgeText({ text: "!" });
    chrome.action.setTitle({ title: `Molt Code: update this extension to v${update.expected}` });
    chrome.action.setBadgeBackgroundColor({ color: required ? "#e5484d" : "#ffc53d" });
    chrome.action.setBadgeTextColor({ color: required ? "#ffffff" : "#1c2024" });
    return;
  }
  if (pairing && (!bridge.connected || (backendStatus && backendStatus.usable === false))) {
    const why = !bridge.connected ? "local bridge disconnected" : backendStatus.message || "not connected to Molt";
    chrome.action.setBadgeText({ text: "!" });
    chrome.action.setTitle({ title: `Molt Code: ${why}` });
    chrome.action.setBadgeBackgroundColor({ color: "#ffc53d" });
    chrome.action.setBadgeTextColor({ color: "#1c2024" });
    return;
  }
  chrome.action.setBadgeText({ text: "" });
  chrome.action.setTitle({ title: "Molt Code" });
}

function applyPendingUpdate() {
  if (updatePending && sessions.size === 0) chrome.runtime.reload();
}

// Unpacked: reload, which picks up the build on disk. Store: ask the Web
// Store; a found update downloads and applies once agents are idle.
async function updateExtension() {
  if (await unpacked) {
    setTimeout(() => chrome.runtime.reload(), 100);
    return { summary: "extension reloading; it reconnects in a few seconds" };
  }
  const { status } = await chrome.runtime.requestUpdateCheck();
  if (status === "update_available") {
    updatePending = true;
    return { summary: "downloading the update from the Chrome Web Store; the extension reloads once agents are idle" };
  }
  if (status === "throttled") fail("update_throttled", "Chrome is limiting update checks; try again in a few minutes.");
  const expected = currentUpdate()?.expected;
  fail("no_update", `The Chrome Web Store does not have ${expected ? `v${expected}` : "a newer build"} yet; try again later.`);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function withTimeout(promise, ms, code, message) {
  return Promise.race([promise, sleep(ms).then(() => fail(code, message))]);
}

async function resolveTab(params) {
  const owner = params.session;
  let tab;
  if (params.tab != null) {
    tab = await chrome.tabs.get(params.tab).catch(() => null);
    if (!tab) fail("no_tab", `tab ${params.tab} does not exist (molt-browser tabs lists them)`);
  } else if (agentTabs[owner] != null) {
    tab = await chrome.tabs.get(agentTabs[owner]).catch(() => null);
    if (!tab) {
      delete agentTabs[owner];
      persist();
    }
  }
  if (!tab) fail("no_agent_tab", "open a background tab first, or pass --tab ID explicitly (molt-browser tabs lists them)");
  if (tabOwners[tab.id] && tabOwners[tab.id] !== owner) {
    fail("tab_in_use", `tab ${tab.id} belongs to another agent session; open your own tab`);
  }
  return tab;
}

async function targetTab(params) {
  const owner = params.session;
  const tab = await resolveTab(params);
  // share_active is --allow-active. allow_active is what extensions <= 0.4.1
  // read, and the CLI now always sends it, so it no longer counts here.
  const shared = !!params.share_active;
  if (!shared) await assertBackground(tab.id);
  allowActive.set(tab.id, shared);
  if (agentTabs[owner] !== tab.id || tabOwners[tab.id] !== owner) {
    agentTabs[owner] = tab.id;
    tabOwners[tab.id] = owner;
    persist();
  }
  return tab;
}

async function assertBackground(tabId) {
  if (!protectForeground) return;
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true, windowType: "normal" });
  if (front?.id === tabId) {
    fail("active_tab", `tab ${tabId} is the user's foreground tab and the Molt extension is set to protect it. Work in a background tab, or pass --allow-active only when the user asked to share it.`);
  }
}

function forgetTab(tabId) {
  allowActive.delete(tabId);
  let changed = tabOwners[tabId] != null;
  delete tabOwners[tabId];
  for (const [session, id] of Object.entries(agentTabs)) {
    if (id === tabId) {
      delete agentTabs[session];
      changed = true;
    }
  }
  if (changed) persist();
}

async function guardInput(tabId) {
  checkNotStopped(tabId);
  if (!allowActive.get(tabId)) await assertBackground(tabId);
}

function checkNotStopped(tabId) {
  if (stopped.has(tabId)) {
    fail(
      "stopped_by_user",
      `The user pressed Stop on tab ${tabId}. Ask them before using it again; they can re-allow it from the Molt toolbar button.`
    );
  }
}

function checkAllowed(tab) {
  checkNotStopped(tab.id);
  const url = tab.url || tab.pendingUrl || "";
  if (/^(chrome|edge|brave|about|devtools|chrome-extension|view-source):/.test(url) || url.startsWith("https://chromewebstore.google.com") || url.startsWith("https://chrome.google.com/webstore")) {
    fail("restricted_page", `Chrome does not let any extension control ${url}. Ask the user to do this page by hand.`);
  }
}

async function cdp(tabId, method, params = {}) {
  try {
    return await chrome.debugger.sendCommand({ tabId }, method, params);
  } catch (e) {
    // An input event that lands while a browser popup (autofill, a native
    // picker) is closing loses its ack: the popup widget goes away mid-way.
    // The event itself was delivered, so carry on.
    if (method.startsWith("Input.") && /Detached while handling command/i.test(e.message)) {
      await sleep(100);
      return {};
    }
    // ...and then Chrome can drop the debugger from the tab. Attach again
    // and retry the command once.
    if (/not attached/i.test(e.message) && sessions.has(tabId)) {
      try {
        await reattach(tabId);
        return await chrome.debugger.sendCommand({ tabId }, method, params);
      } catch (retry) {
        fail("cdp_error", `${method}: ${retry.message}`);
      }
    }
    fail("cdp_error", `${method}: ${e.message}`);
  }
}

async function attach(tab) {
  checkAllowed(tab);
  await guardInput(tab.id);
  let session = sessions.get(tab.id);
  if (!session) {
    try {
      await chrome.debugger.attach({ tabId: tab.id }, "1.3");
    } catch (e) {
      if (!/already attached/i.test(e.message)) fail("attach_failed", `could not control tab ${tab.id}: ${e.message}`);
    }
    session = { console: [], network: new Map(), captures: new Map(), lastCapture: null, cursor: null, lastUsed: Date.now() };
    sessions.set(tab.id, session);
    await Promise.all(["Runtime.enable", "Log.enable", "Network.enable", "Page.enable"].map((m) => cdp(tab.id, m)));
    await keepAlive(tab.id);
  }
  session.lastUsed = Date.now();
  await overlay(tab.id, { op: "show" });
  return session;
}

// Agents work in tabs the user isn't looking at, without switching to them.
// A hidden tab has no focus (typed text is dropped) and runs no animation
// frames. Focus emulation fixes both: Chrome treats the tab as focused and
// keeps it rendering while the debugger is attached.
async function keepAlive(tabId) {
  await cdp(tabId, "Emulation.setFocusEmulationEnabled", { enabled: true });
}

async function detach(tabId) {
  if (!sessions.has(tabId)) return false;
  sessions.delete(tabId);
  allowActive.delete(tabId);
  await chrome.debugger.detach({ tabId }).catch(() => {});
  await overlay(tabId, { op: "hide" }, { inject: false });
  return true;
}

// Detach idle tabs so Chrome's "is debugging this browser" bar goes away.
setInterval(() => {
  const now = Date.now();
  for (const [tabId, s] of sessions) if (now - s.lastUsed > IDLE_MS) detach(tabId);
}, 3000);

chrome.debugger.onDetach.addListener(({ tabId }, reason) => {
  if (!sessions.has(tabId)) return;
  // Only the user's Cancel on Chrome's debugging bar ends the session; other
  // detaches (closing popups, crashes) are re-attached on the next command.
  if (reason !== "canceled_by_user") return;
  sessions.delete(tabId);
  overlay(tabId, { op: "hide" }, { inject: false });
  stopped.add(tabId);
  persist();
});

async function reattach(tabId) {
  // Chrome can report the tab as still attached after dropping it; start
  // clean.
  await chrome.debugger.detach({ tabId }).catch(() => {});
  await chrome.debugger.attach({ tabId }, "1.3");
  await Promise.all(
    ["Runtime.enable", "Log.enable", "Network.enable", "Page.enable"].map((m) => chrome.debugger.sendCommand({ tabId }, m).catch(() => {}))
  );
  await keepAlive(tabId).catch(() => {});
}

chrome.tabs.onRemoved.addListener((tabId) => {
  sessions.delete(tabId);
  if (stopped.delete(tabId)) persist();
  forgetTab(tabId);
});

async function overlay(tabId, msg, { inject = true } = {}) {
  try {
    if (inject) {
      await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["overlay.js"] });
    }
    return await withTimeout(chrome.tabs.sendMessage(tabId, { molt: "overlay", ...msg }, { frameId: 0 }), 2000, "overlay", "overlay timeout");
  } catch {
    return null;
  }
}

// Calls window.__molt.<name>(...args) from lib.js in the page's isolated
// world, injecting lib.js first (a no-op when it's already there).
async function inPage(tabId, name, ...args) {
  if (["target", "field", "findOption", "selectOption", "selectContents", "markFileInput", "scrollBy"].includes(name)) {
    await guardInput(tabId);
  }
  let results;
  try {
    await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["lib.js"] });
    results = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      func: (n, a) => window.__molt[n](...a),
      args: [name, args],
    });
  } catch (e) {
    fail("script_failed", e.message);
  }
  const value = results?.[0]?.result;
  if (value?.error) fail(value.error, value.message);
  return value;
}

// A target from CLI params: a ref, a visible name, or css=<selector>.
function specOf(p) {
  return p.target ?? p.ref ?? (p.selector ? `css=${p.selector}` : null);
}

// Actions answer with the page as it is afterwards, so an agent rarely needs
// a separate snapshot call.
async function withPage(tabId, result, p) {
  if (p.page === false) return result;
  try {
    const snap = await inPage(tabId, "snapshot", { limit: 80 });
    return { ...result, page: snap };
  } catch {
    return result;
  }
}

async function moveCursor(tabId, session, x, y, label) {
  await overlay(tabId, { op: "move", x, y, label, from: session.cursor });
  session.cursor = { x, y };
}

function waitForLoad(tabId, timeoutMs = 30000) {
  return new Promise((resolve) => {
    const done = () => {
      chrome.tabs.onUpdated.removeListener(listener);
      clearTimeout(timer);
      resolve();
    };
    const listener = (id, info) => {
      if (id === tabId && info.status === "complete") done();
    };
    const timer = setTimeout(done, timeoutMs);
    chrome.tabs.onUpdated.addListener(listener);
  });
}

async function pageSummary(tabId, verb) {
  const tab = await chrome.tabs.get(tabId);
  return { tab: tabId, url: tab.url, title: tab.title, summary: `${verb}; tab ${tabId} is now ${tab.url} (${tab.title})` };
}

async function navigateWith(params, verb, action) {
  const tab = await targetTab(params);
  checkAllowed(tab);
  await guardInput(tab.id);
  const loaded = waitForLoad(tab.id);
  await action(tab.id);
  await loaded;
  if (sessions.has(tab.id)) await overlay(tab.id, { op: "show" });
  return pageSummary(tab.id, verb);
}

// Chrome's CDP key table for the keys agents actually press.
const KEYS = {
  Enter: { code: "Enter", keyCode: 13, text: "\r" },
  Tab: { code: "Tab", keyCode: 9 },
  Escape: { code: "Escape", keyCode: 27 },
  Backspace: { code: "Backspace", keyCode: 8 },
  Delete: { code: "Delete", keyCode: 46 },
  ArrowUp: { code: "ArrowUp", keyCode: 38 },
  ArrowDown: { code: "ArrowDown", keyCode: 40 },
  ArrowLeft: { code: "ArrowLeft", keyCode: 37 },
  ArrowRight: { code: "ArrowRight", keyCode: 39 },
  Home: { code: "Home", keyCode: 36 },
  End: { code: "End", keyCode: 35 },
  PageUp: { code: "PageUp", keyCode: 33 },
  PageDown: { code: "PageDown", keyCode: 34 },
  Space: { key: " ", code: "Space", keyCode: 32, text: " " },
};
const MODIFIERS = { Alt: 1, Control: 2, Ctrl: 2, Meta: 4, Cmd: 4, Command: 4, Shift: 8 };

function keyEvent(spec) {
  const parts = spec.split("+");
  const name = parts.pop();
  let modifiers = 0;
  for (const m of parts) {
    if (!(m in MODIFIERS)) fail("bad_key", `unknown modifier ${m} (use Alt, Control, Meta, Shift)`);
    modifiers |= MODIFIERS[m];
  }
  let ev = KEYS[name] ? { key: name, ...KEYS[name] } : null;
  if (!ev && name.length === 1) {
    const upper = name.toUpperCase();
    const code = /[A-Z]/.test(upper) ? `Key${upper}` : /[0-9]/.test(name) ? `Digit${name}` : "";
    ev = { key: name, code, keyCode: upper.charCodeAt(0), text: name };
  }
  if (!ev) fail("bad_key", `unknown key ${name}`);
  // Chords with Control/Meta are shortcuts, not text input.
  if (modifiers & 6) delete ev.text;
  return { ...ev, modifiers };
}

async function pressKey(tabId, spec) {
  await guardInput(tabId);
  const ev = keyEvent(spec);
  const base = { key: ev.key, code: ev.code, windowsVirtualKeyCode: ev.keyCode, modifiers: ev.modifiers };
  await cdp(tabId, "Input.dispatchKeyEvent", { type: ev.text ? "keyDown" : "rawKeyDown", ...base, text: ev.text, unmodifiedText: ev.text });
  await cdp(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...base });
}

async function mouseClick(tabId, x, y) {
  await guardInput(tabId);
  await cdp(tabId, "Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  await cdp(tabId, "Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
  await cdp(tabId, "Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
}

function describe(target) {
  return `${target.role || target.tag} "${target.name || ""}"`;
}

// ---------------------------------------------------------------------------
// Console and network observation
// ---------------------------------------------------------------------------

function push(list, entry) {
  list.push(entry);
  if (list.length > RING) list.splice(0, list.length - RING);
}

function remoteValue(arg) {
  if (arg.type === "string") return arg.value;
  if ("value" in arg) return JSON.stringify(arg.value);
  return arg.description || arg.type;
}

chrome.debugger.onEvent.addListener(({ tabId }, method, params) => {
  const s = sessions.get(tabId);
  if (!s) return;
  switch (method) {
    case "Runtime.consoleAPICalled": {
      const frame = params.stackTrace?.callFrames?.[0];
      push(s.console, {
        level: params.type,
        text: (params.args || []).map(remoteValue).join(" "),
        source: frame ? `${frame.url}:${frame.lineNumber + 1}` : undefined,
        time: params.timestamp,
      });
      break;
    }
    case "Runtime.exceptionThrown": {
      const d = params.exceptionDetails;
      push(s.console, {
        level: "exception",
        text: d.exception?.description || d.text,
        source: d.url ? `${d.url}:${d.lineNumber + 1}` : undefined,
        time: params.timestamp,
      });
      break;
    }
    case "Log.entryAdded": {
      const e = params.entry;
      push(s.console, { level: e.level, text: e.text, source: e.url, origin: e.source, time: e.timestamp });
      break;
    }
    case "Network.requestWillBeSent": {
      s.network.set(params.requestId, {
        id: params.requestId,
        method: params.request.method,
        url: params.request.url,
        type: params.type,
        started: params.wallTime,
        _t0: params.timestamp,
      });
      if (s.network.size > RING) s.network.delete(s.network.keys().next().value);
      break;
    }
    case "Network.responseReceived": {
      const r = s.network.get(params.requestId);
      if (r) Object.assign(r, { status: params.response.status, mime: params.response.mimeType });
      break;
    }
    case "Network.loadingFinished": {
      const r = s.network.get(params.requestId);
      if (r) Object.assign(r, { bytes: params.encodedDataLength, ms: Math.round((params.timestamp - r._t0) * 1000) });
      break;
    }
    case "Page.fileChooserOpened":
      s.onFileChooser?.(params);
      break;
    case "Network.loadingFailed": {
      const r = s.network.get(params.requestId);
      if (r) Object.assign(r, { failed: params.errorText, ms: Math.round((params.timestamp - r._t0) * 1000) });
      break;
    }
  }
});

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

// Methods that run without a grant. None of them touches a page.
const control = {
  // Picks up a new build without a trip to chrome://extensions: the unpacked
  // build from disk, or the Web Store's. The bridge reconnects on its own.
  async reload_extension() {
    return updateExtension();
  },

  // The Molt app's answer to our connect request, after the user allowed it
  // there: a platform-signed token. The platform checks it against this
  // browser's own sign-in; only then does the app's key count.
  async connect_accept(params) {
    const request = liveRequest(params.request_id);
    if (!account) deny("signed_out", "sign in to Molt in the extension first");
    connecting = { ...request, state: "verifying" };
    try {
      await freshAccount();
      const verified = await platformVerify(params.token);
      const next = checkConnection(verified, { request, account, installId, params });
      await storePairing(next);
      connecting = null;
      return {
        connected: true,
        request_id: next.pair_id,
        user_id: next.user_id,
        email: next.email,
        machine_id: next.machine_id,
        browser_install_id: installId,
      };
    } catch (e) {
      // A stale connection is dropped and the popup asks to connect again,
      // unless a newer request took over meanwhile. Anything else shows the
      // failure itself.
      if (!e.reconnect) connecting = { ...request, state: "failed", error: e.message };
      else if (connecting?.request_id === request.request_id) {
        connecting = null;
        await dropStaleConnection();
      }
      throw e;
    }
  },

  // The Molt app declined, or is signed out.
  async connect_deny(params) {
    const request = liveRequest(params.request_id);
    const error = params.reason === "signed_out" ? "The Molt app is not signed in." : "Declined in the Molt app.";
    connecting = { ...request, state: "failed", error };
    return { denied: true };
  },

  // Molt signed out or switched accounts.
  async unpair(params) {
    if (!pairing) return { unpaired: false, summary: "not paired" };
    await verifyRevoke(params.token, pairing);
    await clearPairing();
    return { unpaired: true, summary: "pairing removed" };
  },
};

const deny = (code, message) => {
  throw new AuthError(code, message);
};

function liveRequest(requestId) {
  if (!connecting || connecting.request_id !== requestId || connecting.state !== "waiting") {
    deny("request_gone", "Chrome is no longer waiting for this connect request");
  }
  if (Date.now() > connecting.expires_at) {
    connecting = { ...connecting, state: "failed", error: "Nobody answered in the Molt app in time." };
    deny("request_gone", "the connect request expired");
  }
  return connecting;
}

async function platformUrl() {
  const { platformUrl } = await chrome.storage.local.get("platformUrl");
  return platformUrl || PLATFORM_URL;
}

async function platformVerify(token) {
  if (typeof token !== "string" || !token) deny("bad_connection", "the Molt app sent no connect token");
  let res;
  try {
    res = await fetch(`${await platformUrl()}/api/browser/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${account.token}` },
      body: JSON.stringify({ token }),
    });
  } catch (e) {
    deny("platform_unreachable", `could not reach Molt to verify the connection: ${e.message}`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const code = body?.error?.code || "bad_connection";
    if (code === "signed_out") await signOut();
    const e = new AuthError(code, body?.error?.message || `the platform refused the connection (HTTP ${res.status})`);
    // The app's connect token was made for another Chrome install: this
    // browser's connection is stale, its sign-in is not.
    e.reconnect = res.status === 403 && code === "install_mismatch";
    throw e;
  }
  return body;
}

async function dropStaleConnection() {
  await setReconnect(true);
  if (pairing) await clearPairing();
}

async function setReconnect(on) {
  if (reconnect === on) return;
  reconnect = on;
  if (on) await chrome.storage.local.set({ reconnect });
  else await chrome.storage.local.remove("reconnect");
}

async function storePairing(next) {
  const previous = pairing;
  pairingEpoch += 1;
  lastStatusSeq = 0;
  backendStatus = null;
  pairing = { ...next, paired_at: Date.now() };
  await chrome.storage.local.set({ pairing });
  await setReconnect(false);
  if (previous) for (const tabId of [...sessions.keys()]) await detach(tabId);
  sendHello();
  if (bridge.connected) {
    if (bridge.supportsProof) sendPairingProof();
    else setLegacyHostStatus();
  }
  showUpdate();
}

async function clearPairing() {
  pairingEpoch += 1;
  lastStatusSeq = 0;
  backendStatus = null;
  pairing = null;
  await chrome.storage.local.remove("pairing");
  for (const tabId of [...sessions.keys()]) await detach(tabId);
  sendHello();
  if (bridge.connected) {
    if (bridge.supportsProof) sendPairingProof();
    else setLegacyHostStatus();
  }
  showUpdate();
}

// A build with no auth: sign-in opens the platform's redirect login in a
// tab; it comes back to signed-in.html with a platform token, which is
// traded at once for a browser-only extension token and dropped. Any site
// can navigate to that page, so it only counts with the state this browser
// started sign-in with. A build that carries auth starts there instead
// (startAuthSignIn), from the popup's provider buttons.
async function signIn() {
  if (await authSettings()) deny("signed_out", "sign in with Molt Auth: choose Google or Apple");
  const state = crypto.randomUUID();
  await chrome.storage.session.set({ signInState: { state, expires_at: Date.now() + 10 * 60 * 1000 } });
  const returnUrl = `${chrome.runtime.getURL("signed-in.html")}?state=${state}`;
  await chrome.tabs.create({ url: `${await platformUrl()}/auth/redirect?return_url=${encodeURIComponent(returnUrl)}` });
}

async function finishSignIn({ token, state }) {
  const { signInState } = await chrome.storage.session.get("signInState");
  await chrome.storage.session.remove("signInState");
  if (!signInState || !sameId(signInState.state, state) || Date.now() > signInState.expires_at) {
    throw new Error("This sign-in was not started from the Molt extension. Start it again from the toolbar popup.");
  }
  if (typeof token !== "string" || !token) throw new Error("Sign-in did not return a token.");
  const res = await fetch(`${await platformUrl()}/api/browser/session`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: "{}",
  });
  const body = await res.json().catch(() => ({}));
  // The account signs in to Chrome through Molt Auth (a workspace of its is
  // sealed, S98): the platform mints no extension token for it.
  if (res.status === 403 && body?.error?.code === "auth_required") {
    await setAuthRequired(true);
    const config = await authSettings();
    return { authRequired: true, reachable: !!config, providers: config ? config.providers : [] };
  }
  if (!res.ok || !body.token || !body.user?.id) throw new Error(body?.error?.message || `Sign-in failed (HTTP ${res.status}).`);
  await setAccount({ token: body.token, expires_at: body.expires_at, user: body.user });
  return { email: body.user.email || body.user.name || null };
}

// -- Molt Auth (molt-auth.js) ------------------------------------------------------

const AUTH_UNREACHABLE = "This account signs in through Molt Auth, which this version of the extension cannot reach yet.";

async function authSettings() {
  return authConfig(await chrome.storage.local.get(["authUrl", "authKeys"]));
}

// A build with no auth calls it only once the platform sent this account
// there, or while this browser holds an auth sign-in: the dormant rule.
async function authApi() {
  const config = await authSettings();
  if (!config) {
    if (!authRequired && !authSession && !account?.auth) deny("signed_out", "sign in to Molt first");
    throw new Error(AUTH_UNREACHABLE);
  }
  return authClient({ fetch: (...args) => globalThis.fetch(...args), store: authStore, config });
}

async function setAuthRequired(on) {
  authRequired = on;
  if (on) await chrome.storage.local.set({ authRequired });
  else await chrome.storage.local.remove("authRequired");
}

async function setAuthSignIn(next) {
  authSignIn = next;
  if (next) await chrome.storage.session.set({ authSignIn });
  else await chrome.storage.session.remove("authSignIn");
}

// Starts a sign-in at Molt Auth and opens its page: in `tabId` (the
// signed-in page that offered it), else in a new tab.
async function startAuthSignIn(provider, tabId) {
  const api = await authApi();
  authError = null;
  if (authPoll) clearTimeout(authPoll);
  const s = await api.startSignIn(provider);
  await setAuthSignIn({ id: s.id, url: s.url, code: s.code, interval: s.interval, deadline: s.deadline });
  if (tabId != null) await chrome.tabs.update(tabId, { url: s.url });
  else await chrome.tabs.create({ url: s.url });
  scheduleAuthPoll(s.id);
}

async function reopenAuthSignIn() {
  if (!authSignIn) deny("signed_out", "no sign-in is waiting");
  await chrome.tabs.create({ url: authSignIn.url });
}

async function cancelAuthSignIn() {
  if (authPoll) clearTimeout(authPoll);
  authError = null;
  await setAuthSignIn(null);
  if (!account) await setAuthRequired(false);
}

let authPoll = null;

function scheduleAuthPoll(id) {
  if (authPoll) clearTimeout(authPoll);
  if (!authSignIn || authSignIn.id !== id) return;
  authPoll = setTimeout(() => {
    authPoll = null;
    pollAuthSignIn(id);
  }, authSignIn.interval * 1000);
}

async function endAuthSignIn(error) {
  authError = error;
  await setAuthSignIn(null);
}

const AUTH_ENDED = {
  device_key_retired: "Molt Auth no longer accepts this browser's key. Sign in again; it makes a new one.",
  conflict: "This sign-in matches more than one Molt account. Sign in from a device you already use.",
};

async function pollAuthSignIn(id) {
  if (!authSignIn || authSignIn.id !== id) return;
  if (Date.now() / 1000 >= authSignIn.deadline) return endAuthSignIn("The sign-in expired. Start it again.");
  let r;
  try {
    r = await (await authApi()).pollSignIn(id);
  } catch (e) {
    // The network: try again at the next interval. Anything else ends it.
    if (e.code === "unreachable" || e.code === "timeout") return scheduleAuthPoll(id);
    return authSignIn?.id === id ? endAuthSignIn(`Signing in to Molt Auth failed (${e.code || "error"}).`) : undefined;
  }
  // Cancelled or replaced meanwhile: this answer is not current.
  if (!authSignIn || authSignIn.id !== id) return;
  if (r.status === "complete") {
    try {
      await finishAuthSignIn(r.session);
    } catch (e) {
      await endAuthSignIn(e.message || "Signing in to Molt Auth failed.");
    }
    return;
  }
  if (r.status === "denied") return endAuthSignIn(AUTH_ENDED[r.reason] || "Molt Auth refused the sign-in.");
  if (r.status === "expired") return endAuthSignIn("The sign-in expired. Start it again.");
  scheduleAuthPoll(id);
}

// The sign-in is done: this browser's device asks auth for its extension
// token, which then stands where the platform's would.
async function finishAuthSignIn(session) {
  await setAuthSignIn(null);
  authSession = session;
  await chrome.storage.local.set({ authSession });
  const t = await (await authApi()).extensionToken(installId);
  if (!sameId(t.user_id, session.user_id)) throw new Error("Molt Auth answered for another account.");
  await setAccount({ token: t.token, expires_at: t.expires_at, user: { id: t.user_id, email: session.email, name: null }, auth: true });
  await setAuthRequired(false);
  authError = null;
}

// The account before its token is used: an auth token near its end is asked
// again from this browser's device. A device auth removed signs out.
async function freshAccount() {
  if (!account?.auth) return account;
  const now = Math.floor(Date.now() / 1000);
  if (account.expires_at - now > RENEW_BEFORE) return account;
  try {
    const t = await (await authApi()).extensionToken(installId);
    if (!sameId(t.user_id, account.user.id)) {
      await signOut();
      deny("signed_out", "Molt Auth answered for another account; sign in again");
    }
    account = { ...account, token: t.token, expires_at: t.expires_at };
    await chrome.storage.local.set({ account });
  } catch (e) {
    if (e instanceof AuthError) throw e;
    if (e.status === 401 || e.status === 403 || !(account.expires_at > now)) {
      await signOut();
      deny("signed_out", "Sign in to Molt in the extension again");
    }
    // Still live: the old token serves until the next try.
  }
  return account;
}

async function setAccount(next) {
  // A different account never inherits this browser's connection.
  if (pairing && pairing.user_id !== next.user.id) await clearPairing();
  account = next;
  connecting = null;
  await chrome.storage.local.set({ account });
}

async function signOut() {
  const session = authSession;
  const api = session ? await authApi().catch(() => null) : null;
  account = null;
  connecting = null;
  authSession = null;
  authError = null;
  if (authPoll) clearTimeout(authPoll);
  await chrome.storage.local.remove(["account", "authSession"]);
  await setAuthRequired(false);
  await setAuthSignIn(null);
  await setReconnect(false);
  if (pairing) await clearPairing();
  // Best effort, after the sign-out here is done: auth ends the session.
  if (api) await api.signOut(session.sid);
}

// Asks the Molt app on this computer to connect. The host holds the request
// until the app picks it up (molt-browser watch) and shows its Allow modal.
function requestConnect() {
  if (!account) throw new Error("Sign in to Molt first.");
  if (!port || !bridge.connected) throw new Error("The Molt app bridge is not running.");
  const request_id = crypto.randomUUID();
  connecting = { request_id, state: "waiting", expires_at: Date.now() + CONNECT_TTL_MS };
  port.postMessage({
    type: "connect_request",
    request: {
      request_id,
      browser_install_id: installId,
      user: { id: account.user.id, email: account.user.email || null, name: account.user.name || null },
    },
  });
}

function cancelConnect() {
  if (connecting?.state === "waiting") port?.postMessage({ type: "connect_cancel", request_id: connecting.request_id });
  connecting = null;
}

const handlers = {
  async tabs() {
    const [focused] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const tabs = await chrome.tabs.query({});
    return {
      tabs: tabs.map((t) => ({
        id: t.id,
        window: t.windowId,
        active: t.active,
        focused: t.id === focused?.id,
        agent: tabOwners[t.id] != null,
        controlled: sessions.has(t.id),
        stopped: stopped.has(t.id),
        url: t.url,
        title: t.title,
      })),
    };
  },

  async open({ url, focus, session }) {
    const [current] = await chrome.tabs.query({ active: true, lastFocusedWindow: true, windowType: "normal" });
    const tab = await chrome.tabs.create({ url, active: !!focus, windowId: current?.windowId });
    const loaded = waitForLoad(tab.id);
    agentTabs[session] = tab.id;
    tabOwners[tab.id] = session;
    persist();
    await groupTab(tab);
    if ((await chrome.tabs.get(tab.id)).status !== "complete") await loaded;
    if (focus) await chrome.windows.update(tab.windowId, { focused: true });
    return pageSummary(tab.id, `opened tab ${tab.id}${focus ? "" : " in the background"}`);
  },

  navigate: (p) => navigateWith(p, `loaded ${p.url}`, (id) => chrome.tabs.update(id, { url: p.url })),
  back: (p) => navigateWith(p, "went back", (id) => chrome.tabs.goBack(id)),
  forward: (p) => navigateWith(p, "went forward", (id) => chrome.tabs.goForward(id)),
  reload: (p) => navigateWith(p, "reloaded", (id) => chrome.tabs.reload(id)),

  async focus(p) {
    const tab = await targetTab({ ...p, share_active: true });
    await chrome.tabs.update(tab.id, { active: true });
    await chrome.windows.update(tab.windowId, { focused: true });
    return pageSummary(tab.id, "focused");
  },

  async release(p) {
    const tab = await targetTab({ ...p, share_active: true });
    const was = await detach(tab.id);
    forgetTab(tab.id);
    return { tab: tab.id, summary: was ? `released tab ${tab.id}` : `tab ${tab.id} was not under control` };
  },

  async close(p) {
    const tab = await resolveTab(p);
    checkNotStopped(tab.id);
    if (!p.share_active) await assertBackground(tab.id);
    await detach(tab.id);
    await chrome.tabs.remove(tab.id);
    forgetTab(tab.id);
    return { tab: tab.id, summary: `closed tab ${tab.id}` };
  },

  async snapshot(p) {
    const tab = await targetTab(p);
    await attach(tab);
    const snap = await inPage(tab.id, "snapshot", { limit: p.limit ?? 150, offset: p.offset ?? 0, all: !!p.all });
    return { tab: tab.id, ...snap };
  },

  async text(p) {
    const tab = await targetTab(p);
    checkAllowed(tab);
    return inPage(tab.id, "text", p.max ?? 20000);
  },

  async screenshot(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    const view = await inPage(tab.id, "viewport");
    await overlay(tab.id, { op: "conceal" });
    let shot;
    try {
      shot = await withTimeout(
        cdp(tab.id, "Page.captureScreenshot", { format: "png" }),
        10000,
        "not_rendered",
        `Chrome did not render tab ${tab.id} (background tabs sometimes don't paint). Run molt-browser focus first.`
      );
    } finally {
      await overlay(tab.id, { op: "reveal" });
    }
    const captureId = `${tab.id}:${Date.now().toString(36)}`;
    // Only the latest capture can anchor a coordinate click.
    s.captures = new Map([[captureId, view]]);
    s.lastCapture = captureId;
    return {
      tab: tab.id,
      data: shot.data,
      capture_id: captureId,
      width: Math.round(view.w * view.dpr),
      height: Math.round(view.h * view.dpr),
      url: tab.url,
    };
  },

  async click(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    let x, y, what;
    if (p.capture_id) {
      const cap = s.captures.get(p.capture_id);
      if (!cap || s.lastCapture !== p.capture_id) {
        fail("stale_capture", `capture ${p.capture_id} is not the latest screenshot of tab ${tab.id}; take a new one`);
      }
      const now = await inPage(tab.id, "viewport");
      if (now.scroll_x !== cap.scroll_x || now.scroll_y !== cap.scroll_y || now.url !== cap.url) {
        fail("stale_capture", "the page scrolled or navigated since that screenshot; take a new one");
      }
      x = p.x / cap.dpr;
      y = p.y / cap.dpr;
      what = `point (${Math.round(p.x)},${Math.round(p.y)})`;
    } else {
      const target = await inPage(tab.id, "target", specOf(p));
      ({ x, y } = target);
      what = describe(target);
      if (target.obscured_by) what += ` (covered by ${target.obscured_by})`;
    }
    await clickAt(tab.id, s, x, y, `Clicking ${what}`);
    await sleep(400);
    return withPage(tab.id, await pageSummary(tab.id, `clicked ${what}`), p);
  },

  async type(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    let what = "the focused element";
    const spec = specOf(p);
    if (spec) {
      const target = await inPage(tab.id, "target", spec);
      what = describe(target);
      await clickAt(tab.id, s, target.x, target.y, `Typing into ${what}`, { pulse: false });
    }
    if (p.clear) await inPage(tab.id, "selectContents");
    // One insertText for the whole string: long text lands at once.
    await guardInput(tab.id);
    if (p.text) await cdp(tab.id, "Input.insertText", { text: p.text });
    if (p.submit) await pressKey(tab.id, "Enter");
    await sleep(p.submit ? 600 : 100);
    return withPage(tab.id, await pageSummary(tab.id, `typed ${p.text.length} characters into ${what}${p.submit ? " and pressed Enter" : ""}`), p);
  },

  // Fills a whole form in one call: [{target, value}, ...]. Text fields get
  // their contents replaced, selects and custom dropdowns pick the option,
  // checkboxes are set to true/false, file fields get the file paths.
  async fill(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    const done = [];
    for (const { target, value, files } of p.fields || []) {
      try {
        done.push(files ? await uploadFiles(tab.id, s, target, files) : await fillField(tab.id, s, target, value));
      } catch (e) {
        e.message = `${target}: ${e.message}${done.length ? ` (already set: ${done.join("; ")})` : ""}`;
        throw e;
      }
    }
    if (p.submit) {
      await pressKey(tab.id, "Enter");
      await sleep(600);
    }
    return withPage(tab.id, await pageSummary(tab.id, `filled ${done.length} field(s): ${done.join("; ")}${p.submit ? "; pressed Enter" : ""}`), p);
  },

  async select(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    const what = await chooseOption(tab.id, s, specOf(p), p.option);
    return withPage(tab.id, await pageSummary(tab.id, what), p);
  },

  async press(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    await overlay(tab.id, { op: "label", label: `Pressing ${p.key}`, at: s.cursor });
    await pressKey(tab.id, p.key);
    await sleep(200);
    return withPage(tab.id, await pageSummary(tab.id, `pressed ${p.key}`), p);
  },

  async scroll(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    const spec = specOf(p);
    if (spec) {
      const target = await inPage(tab.id, "target", spec);
      await moveCursor(tab.id, s, target.x, target.y, `Scrolled to ${describe(target)}`);
      return withPage(tab.id, await pageSummary(tab.id, `scrolled ${describe(target)} into view`), p);
    }
    const view = await inPage(tab.id, "viewport");
    const sign = p.direction === "up" ? -1 : 1;
    const x = view.w / 2;
    const y = view.h / 2;
    const deltaY = sign * (p.pages ?? 1) * view.h * 0.85;
    await moveCursor(tab.id, s, x, y, `Scrolling ${p.direction}`);
    await guardInput(tab.id);
    if (view.hidden) {
      // Chrome holds synthetic wheel events for tabs that aren't painting.
      await inPage(tab.id, "scrollBy", deltaY);
    } else {
      // A wheel event scrolls whatever is under the cursor, like a user would.
      await cdp(tab.id, "Input.dispatchMouseEvent", { type: "mouseWheel", x, y, deltaX: 0, deltaY });
    }
    await sleep(300);
    const after = await inPage(tab.id, "viewport");
    return withPage(
      tab.id,
      { tab: tab.id, scroll_y: after.scroll_y, page_h: after.page_h, summary: `scrolled ${p.direction} to ${after.scroll_y}/${after.page_h - after.h} px` },
      p
    );
  },

  async eval(p) {
    const tab = await targetTab(p);
    await guardInput(tab.id);
    await attach(tab);
    const r = await cdp(tab.id, "Runtime.evaluate", {
      expression: p.expression,
      returnByValue: true,
      awaitPromise: true,
      userGesture: true,
    });
    if (r.exceptionDetails) {
      fail("js_error", r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    }
    const value = r.result.value === undefined ? null : r.result.value;
    const json = JSON.stringify(value);
    if (json && json.length > 500000) fail("too_large", `result is ${json.length} bytes; return less`);
    return { tab: tab.id, value };
  },

  async console(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    const entries = s.console.slice(-(p.limit ?? 100));
    if (p.clear) s.console = [];
    return { tab: tab.id, entries, note: "recorded while molt-browser is attached to this tab" };
  },

  async network(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    let entries = [...s.network.values()].map(({ _t0, ...r }) => r);
    if (p.filter) entries = entries.filter((r) => r.url.includes(p.filter));
    entries = entries.slice(-(p.limit ?? 100));
    if (p.clear) s.network.clear();
    return { tab: tab.id, entries };
  },

  async body(p) {
    const tab = await targetTab(p);
    await attach(tab);
    const r = await cdp(tab.id, "Network.getResponseBody", { requestId: p.request_id });
    return { tab: tab.id, ...r };
  },

  // Gives a page files without the OS file picker: straight onto the file
  // input when there is one, otherwise by clicking the target with Chrome's
  // file chooser intercepted.
  async upload(p) {
    const tab = await targetTab(p);
    const s = await attach(tab);
    const what = await uploadFiles(tab.id, s, specOf(p), p.files);
    return withPage(tab.id, await pageSummary(tab.id, what), p);
  },
};

async function clickAt(tabId, s, x, y, label, { pulse = true } = {}) {
  await guardInput(tabId);
  await moveCursor(tabId, s, x, y, label);
  await mouseClick(tabId, x, y);
  if (pulse) await overlay(tabId, { op: "pulse" });
}

async function fillField(tabId, s, target, value) {
  const f = await inPage(tabId, "field", target);
  const what = describe(f);
  switch (f.kind) {
    case "select":
    case "choose":
      return chooseOption(tabId, s, target, value);
    case "check": {
      const want = /^(true|on|yes|1|checked)$/i.test(String(value));
      if (want !== f.checked) await clickAt(tabId, s, f.x, f.y, `${want ? "Checking" : "Unchecking"} ${what}`);
      return `${what} ${want ? "checked" : "unchecked"}`;
    }
    case "file":
      return uploadFiles(tabId, s, target, [].concat(value));
    case "text":
      await clickAt(tabId, s, f.x, f.y, `Filling ${what}`, { pulse: false });
      await inPage(tabId, "selectContents");
      await guardInput(tabId);
      await cdp(tabId, "Input.insertText", { text: String(value) });
      // Let the page settle (autofill popups, input handlers) before the
      // next field's click.
      await sleep(250);
      return `${what} = ${String(value).length} chars`;
    default:
      fail("not_fillable", `${what} is not a form field; use click`);
  }
}

// Native <select> is set directly; custom dropdowns are clicked open and the
// option clicked, like a user would.
async function chooseOption(tabId, s, target, option) {
  const f = await inPage(tabId, "field", target);
  const what = describe(f);
  if (f.kind === "select") {
    await guardInput(tabId);
    await moveCursor(tabId, s, f.x, f.y, `Choosing ${option}`);
    const r = await inPage(tabId, "selectOption", target, option);
    return `${what} set to "${r.chosen}"`;
  }
  await clickAt(tabId, s, f.x, f.y, `Opening ${what}`);
  let opt;
  for (let i = 0; i < 15; i++) {
    await sleep(150);
    try {
      opt = await inPage(tabId, "findOption", option);
      break;
    } catch (e) {
      if (i === 14) throw e;
    }
  }
  await clickAt(tabId, s, opt.x, opt.y, `Choosing ${opt.name}`);
  await sleep(200);
  return `${what} set to "${opt.name}"`;
}

async function uploadFiles(tabId, s, target, files) {
  await guardInput(tabId);
  const mark = `u${Date.now().toString(36)}`;
  const marked = await inPage(tabId, "markFileInput", target, mark);
  if (marked.ok) {
    const found = await cdp(tabId, "Runtime.evaluate", { expression: `document.querySelector('[data-molt-upload="${mark}"]')` });
    if (!found.result?.objectId) fail("not_found", "could not reach the file input from the page");
    await guardInput(tabId);
    await cdp(tabId, "DOM.setFileInputFiles", { files, objectId: found.result.objectId });
    await sleep(300);
    return `attached ${files.length} file(s)`;
  }
  if (!target) fail("not_found", "no single file input on the page; pass the upload button or field as the target");
  // No input to reach: click the control with the chooser intercepted, and
  // hand the files to whatever input the page opens it for.
  const t = await inPage(tabId, "target", target);
  await cdp(tabId, "Page.setInterceptFileChooserDialog", { enabled: true });
  try {
    const opened = new Promise((resolve) => (s.onFileChooser = resolve));
    await clickAt(tabId, s, t.x, t.y, `Uploading via ${describe(t)}`);
    const chooser = await withTimeout(opened, 5000, "no_file_chooser", `clicking ${describe(t)} did not open a file chooser`);
    await guardInput(tabId);
    await cdp(tabId, "DOM.setFileInputFiles", { files, backendNodeId: chooser.backendNodeId });
  } finally {
    s.onFileChooser = null;
    await cdp(tabId, "Page.setInterceptFileChooserDialog", { enabled: false }).catch(() => {});
  }
  await sleep(300);
  return `attached ${files.length} file(s) via ${describe(t)}`;
}

async function groupTab(tab) {
  try {
    const key = `group:${tab.windowId}`;
    const saved = (await chrome.storage.session.get(key))[key];
    const existing = saved != null ? await chrome.tabGroups.get(saved).catch(() => null) : null;
    const groupId = await chrome.tabs.group({ tabIds: [tab.id], ...(existing ? { groupId: existing.id } : { createProperties: { windowId: tab.windowId } }) });
    if (!existing) {
      await chrome.tabGroups.update(groupId, { title: "Molt", color: "purple" });
      await chrome.storage.session.set({ [key]: groupId });
    }
  } catch {
    // Grouping is cosmetic.
  }
}

// ---------------------------------------------------------------------------
// Popup and overlay messages
// ---------------------------------------------------------------------------

// Account and connection actions only count from the extension's own popup;
// content scripts report the page's URL here.
const fromExtensionPage = (sender, page) => sender.id === chrome.runtime.id && sender.url?.startsWith(chrome.runtime.getURL(page));

// Popup actions: each answers { ok, error? } once done.
const popupActions = {
  sign_in: signIn,
  sign_out: signOut,
  auth_sign_in: (msg) => startAuthSignIn(msg.provider, null),
  auth_reopen: reopenAuthSignIn,
  auth_cancel: cancelAuthSignIn,
  connect: async () => requestConnect(),
  cancel_connect: async () => cancelConnect(),
  disconnect: clearPairing,
  update: updateExtension,
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.molt === "signed_in" && fromExtensionPage(sender, "signed-in.html")) {
    ready
      .then(() => finishSignIn(msg))
      .then(
        (r) => sendResponse({ ok: true, ...r }),
        (e) => sendResponse({ ok: false, error: e.message || String(e) })
      );
    return true;
  }
  // The signed-in page offers Molt Auth's sign-in when the platform sent the
  // account there; its page opens in that same tab.
  if (msg?.molt === "auth_sign_in" && fromExtensionPage(sender, "signed-in.html")) {
    ready
      .then(() => startAuthSignIn(msg.provider, sender.tab?.id ?? null))
      .then(
        () => sendResponse({ ok: true }),
        (e) => sendResponse({ ok: false, error: e.message || String(e) })
      );
    return true;
  }
  if (Object.hasOwn(popupActions, msg?.molt) && fromExtensionPage(sender, "popup.html")) {
    ready
      .then(() => popupActions[msg.molt](msg))
      .then(
        () => sendResponse({ ok: true }),
        (e) => sendResponse({ ok: false, error: e.message || String(e) })
      );
    return true;
  }
  if (msg?.molt === "stop") {
    const tabId = msg.tabId ?? sender.tab?.id;
    if (tabId != null) {
      stopped.add(tabId);
      forgetTab(tabId);
      persist();
      detach(tabId).then(() => sendResponse({ ok: true }));
      return true;
    }
  }
  if (msg?.molt === "allow") {
    stopped.delete(msg.tabId);
    persist();
    sendResponse({ ok: true });
  }
  if (msg?.molt === "state") {
    ready.then(async () => {
      if (!port) connect();
      else port.postMessage({ type: "check_status" });
      // A build that carries auth offers it from the first screen (`direct`).
      const config = await authSettings();
      const direct = !!config && !account;
      const offered = direct || authRequired || authSignIn || authError;
      const update = currentUpdate();
      const usable = !!(
        bridge.connected &&
        bridge.supportsProof &&
        pairing &&
        backendStatus &&
        backendStatus.epoch === pairingEpoch &&
        backendStatus.pair_id === pairing.pair_id &&
        backendStatus.usable === true &&
        backendStatus.code === "connected" &&
        update?.state !== "required"
      );
      sendResponse({
        bridge,
        backendStatus,
        usable,
        version: VERSION,
        update,
        updatePending,
        unpacked: await unpacked,
        account: account && { email: account.user.email, name: account.user.name },
        protectForeground,
        pairing: pairing && { email: pairing.email, machine_name: pairing.machine_name, paired_at: pairing.paired_at },
        connecting: connecting && { state: connecting.state, error: connecting.error || null },
        reconnect: reconnect && !pairing,
        // Null unless this build signs in at Molt Auth or the platform sent the account there.
        auth: offered
          ? {
              required: authRequired || direct,
              direct,
              reachable: !!config,
              providers: config ? config.providers : [],
              signingIn: !!authSignIn,
              code: authSignIn?.code || null,
              error: authError,
            }
          : null,
        tab: msg.tabId == null ? null : { controlled: sessions.has(msg.tabId), stopped: stopped.has(msg.tabId) },
      });
    });
    return true;
  }
});
