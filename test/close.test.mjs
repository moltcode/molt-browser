// node --test test/  — close tab handler: ownership, Stop, foreground
// protection, and debugger/session cleanup through the real service worker.
import { test } from "node:test";
import assert from "node:assert/strict";
import { fakeChrome, loadServiceWorker } from "./fakes.mjs";

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

const key = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const publicKey = b64url(await crypto.subtle.exportKey("raw", key.publicKey));

const pairing = {
  pair_id: "p1",
  kid: "k1",
  public_key: publicKey,
  user_id: "u1",
  email: "me@example.com",
  machine_id: "m1",
  machine_name: "mac",
  browser_install_id: "b1",
  verified: "platform",
  paired_at: 1,
};

async function grantFor(session_id) {
  const now = Math.floor(Date.now() / 1000);
  const body = b64url(
    Buffer.from(
      JSON.stringify({
        v: 1,
        aud: "molt-browser",
        scope: "drive",
        kid: pairing.kid,
        pair_id: pairing.pair_id,
        user_id: pairing.user_id,
        machine_id: pairing.machine_id,
        browser_install_id: pairing.browser_install_id,
        session_id,
        iat: now,
        exp: now + 300,
      })
    )
  );
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, new TextEncoder().encode(body));
  return `${body}.${b64url(new Uint8Array(sig))}`;
}

let ids = 0;

async function setup(t, { tabs = [], local = {}, session = {} } = {}) {
  const byId = new Map(tabs.map((tab) => [tab.id, { windowId: 1, status: "complete", active: false, ...tab }]));
  const removed = [];
  const attached = new Set();
  const detached = [];
  const fake = fakeChrome({
    local: { installId: "b1", pairing: structuredClone(pairing), ...local },
    session: structuredClone(session),
  });
  fake.chrome.tabs.get = async (id) => {
    const tab = byId.get(id);
    if (!tab) throw new Error(`No tab with id: ${id}`);
    return structuredClone(tab);
  };
  fake.chrome.tabs.query = async (q = {}) => {
    let list = [...byId.values()];
    if (q.active) list = list.filter((tab) => tab.active);
    return list.map((tab) => structuredClone(tab));
  };
  fake.chrome.tabs.remove = async (id) => {
    if (!byId.has(id)) throw new Error(`No tab with id: ${id}`);
    byId.delete(id);
    removed.push(id);
    for (const f of fake.chrome.tabs.onRemoved.fns) f(id);
  };
  fake.chrome.tabs.sendMessage = async () => ({ ok: true });
  fake.chrome.scripting = {
    executeScript: async () => [{ result: { ok: true } }],
  };
  fake.chrome.debugger.attach = async ({ tabId }) => {
    attached.add(tabId);
  };
  fake.chrome.debugger.detach = async ({ tabId }) => {
    attached.delete(tabId);
    detached.push(tabId);
  };
  fake.chrome.debugger.sendCommand = async () => ({ result: { value: null } });

  await loadServiceWorker(t, fake, async () => {
    throw new Error("unexpected fetch");
  });
  fake.port.deliver({ type: "ready", version: "0.4.5", min_protocol: 3 });

  async function call(sessionId, method, params = {}) {
    const id = ++ids;
    fake.port.deliver({ id, method, params, grant: await grantFor(sessionId) });
    return fake.port.next((m) => m.id === id);
  }

  return { fake, byId, removed, attached, detached, call };
}

test("close closes the session's default agent tab, detaches debugger, and clears ownership", async (t) => {
  const { fake, byId, removed, attached, detached, call } = await setup(t, {
    tabs: [
      { id: 10, url: "https://example.com", title: "Example", active: false },
      { id: 11, url: "https://user.example", title: "User", active: true },
    ],
    session: { agentTabs: { "sess-a": 10 }, tabOwners: { 10: "sess-a" } },
  });

  // Attach the debugger via eval so we verify close cleans up debugger state.
  const ev = await call("sess-a", "eval", { expression: "1 + 1" });
  assert.equal(ev.ok, true, JSON.stringify(ev.error));
  assert.ok(attached.has(10));

  const res = await call("sess-a", "close");
  assert.equal(res.ok, true, JSON.stringify(res.error));
  assert.deepEqual(res.result, { tab: 10, summary: "closed tab 10" });
  assert.deepEqual(removed, [10]);
  assert.deepEqual(detached, [10]);
  assert.equal(attached.has(10), false);
  assert.equal(byId.has(10), false);
  assert.equal(fake.session.agentTabs["sess-a"], undefined);
  assert.equal(fake.session.tabOwners[10], undefined);

  // Subsequent default close fails with no_agent_tab (never touches foreground tab 11).
  const again = await call("sess-a", "close");
  assert.equal(again.ok, false);
  assert.equal(again.error.code, "no_agent_tab");
  assert.equal(byId.has(11), true);
});

test("close --tab closes an earlier tab owned by the session without clobbering its default tab", async (t) => {
  const { fake, byId, removed, call } = await setup(t, {
    tabs: [
      { id: 10, url: "https://one.example", title: "One" },
      { id: 20, url: "https://two.example", title: "Two" },
    ],
    session: { agentTabs: { "sess-a": 20 }, tabOwners: { 10: "sess-a", 20: "sess-a" } },
  });

  const res = await call("sess-a", "close", { tab: 10 });
  assert.equal(res.ok, true, JSON.stringify(res.error));
  assert.deepEqual(res.result, { tab: 10, summary: "closed tab 10" });
  assert.deepEqual(removed, [10]);
  assert.equal(byId.has(10), false);
  assert.equal(byId.has(20), true);
  assert.equal(fake.session.agentTabs["sess-a"], 20);
  assert.equal(fake.session.tabOwners[10], undefined);
  assert.equal(fake.session.tabOwners[20], "sess-a");
});

test("close refuses a tab owned by another session (tab_in_use)", async (t) => {
  const { fake, byId, removed, call } = await setup(t, {
    tabs: [{ id: 10, url: "https://one.example", title: "One" }],
    session: { agentTabs: { "sess-a": 10 }, tabOwners: { 10: "sess-a" } },
  });

  const res = await call("sess-b", "close", { tab: 10 });
  assert.equal(res.ok, false);
  assert.equal(res.error.code, "tab_in_use");
  assert.deepEqual(removed, []);
  assert.equal(byId.has(10), true);
  assert.equal(fake.session.tabOwners[10], "sess-a");
});

test("close refuses a missing tab (no_tab)", async (t) => {
  const { call } = await setup(t, { tabs: [] });
  const res = await call("sess-a", "close", { tab: 999 });
  assert.equal(res.ok, false);
  assert.equal(res.error.code, "no_tab");
});

test("close respects protectForeground unless --allow-active (share_active) is passed", async (t) => {
  const { fake, byId, removed, call } = await setup(t, {
    tabs: [
      { id: 10, url: "https://front.example", title: "Front", active: true },
      { id: 20, url: "https://bg.example", title: "Bg", active: false },
    ],
    local: { protectForeground: true },
    session: { agentTabs: { "sess-a": 20 }, tabOwners: { 20: "sess-a" } },
  });

  const denied = await call("sess-a", "close", { tab: 10 });
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "active_tab");
  assert.deepEqual(removed, []);
  assert.equal(byId.has(10), true);
  // Refused close must not claim tab 10 or clobber sess-a's default tab.
  assert.equal(fake.session.agentTabs["sess-a"], 20);
  assert.equal(fake.session.tabOwners[10], undefined);

  const allowed = await call("sess-a", "close", { tab: 10, share_active: true });
  assert.equal(allowed.ok, true, JSON.stringify(allowed.error));
  assert.deepEqual(removed, [10]);
  assert.equal(byId.has(10), false);
  assert.equal(fake.session.agentTabs["sess-a"], 20);
});

test("close respects Stop (stopped_by_user) without mutating ownership", async (t) => {
  const { fake, byId, removed, call } = await setup(t, {
    tabs: [
      { id: 10, url: "https://stopped.example", title: "Stopped" },
      { id: 20, url: "https://mine.example", title: "Mine" },
    ],
    session: { stopped: [10], agentTabs: { "sess-a": 20 }, tabOwners: { 20: "sess-a" } },
  });

  const res = await call("sess-a", "close", { tab: 10 });
  assert.equal(res.ok, false);
  assert.equal(res.error.code, "stopped_by_user");
  assert.deepEqual(removed, []);
  assert.equal(byId.has(10), true);
  assert.equal(fake.session.agentTabs["sess-a"], 20);
  assert.equal(fake.session.tabOwners[10], undefined);
});

test("close works on about:blank tabs owned by the session", async (t) => {
  const { byId, removed, call } = await setup(t, {
    tabs: [{ id: 10, url: "about:blank", title: "" }],
    session: { agentTabs: { "sess-a": 10 }, tabOwners: { 10: "sess-a" } },
  });

  const res = await call("sess-a", "close");
  assert.equal(res.ok, true, JSON.stringify(res.error));
  assert.deepEqual(removed, [10]);
  assert.equal(byId.has(10), false);
});
