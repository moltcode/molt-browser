// End-to-end check against a real Chrome, in a throwaway profile.
//
//   make build && node scripts/e2e.mjs [--headed]
//
// Starts Chrome over --remote-debugging-pipe, loads extension/ unpacked
// (Extensions.loadUnpacked), registers the native host inside the temp
// profile, serves a small test page, then runs the molt-browser CLI against
// it exactly as an agent would. Your own Chrome profile is never touched.
//
// This process also plays the Molt app and the platform: the app holds an
// Ed25519 key, picks up the extension's connect request (molt-browser watch),
// answers it with a connect token, and mints grants for agent sessions over
// the same HTTP endpoint shape the backend serves; the platform's
// /api/browser/verify checks that token against the extension's sign-in.
// A second server plays Molt Auth (test/fake-auth.mjs, the real protocol).
// The first part runs as a build with no auth (the source tree), which signs
// in through the platform and never reaches auth; then the extension is
// pointed at auth (a local stack's override, as a packaged build's pins) and
// signs in there from the popup's first screen.
import { spawn, execFile } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign as edSign } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { connect as netConnect } from "node:net";
import { tmpdir, platform, arch } from "node:os";
import { join, resolve } from "node:path";
import { fakeAuth } from "../test/fake-auth.mjs";

const root = resolve(import.meta.dirname, "..");
const headed = process.argv.includes("--headed");
const chrome =
  process.env.CHROME ||
  (platform() === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome");
const plat = `${platform()}-${arch() === "arm64" ? "arm64" : "x64"}`;
const bin = join(root, "dist", plat, "molt-browser");
if (!existsSync(bin)) throw new Error(`build first: ${bin} is missing`);

const tmp = mkdtempSync(join(tmpdir(), "molt-browser-e2e-"));
const profile = join(tmp, "profile");
const state = join(tmp, "state");
const hostDir = join(profile, "NativeMessagingHosts");
mkdirSync(hostDir, { recursive: true });
const env = { ...process.env, MOLT_PLUGIN_DIR: root, MOLT_PLUGIN_STATE_DIR: state, MOLT_BROWSER_HOST_DIRS: hostDir };

const page = `<!doctype html><title>Molt e2e</title>
<body style="font:16px sans-serif;padding:40px;height:3000px">
<h1 id=h>Molt e2e</h1>
<input id=name placeholder="Your name">
<button id=go onclick="document.getElementById('h').textContent='Hello, '+document.getElementById('name').value; console.log('clicked', 42); fetch('/api/ping')">Greet</button>
<a href="/two">Second page</a>
<input type=file id=file style="display:none" onchange="document.title='got '+this.files[0].name">
<button style="position:absolute;top:2400px">Far button</button>
<script>console.warn('page ready')</script></body>`;
// A form with every kind of field fill handles, including a custom dropdown
// and an upload button whose file input is detached from the document.
// autocomplete=off: headless Chrome drops the debugger when a click lands
// while its autofill popup closes (a real window doesn't).
const form = `<!doctype html><title>Form</title><body style="font:16px sans-serif;padding:30px">
<label for=email>Email</label> <input id=email autocomplete=off><br><br>
<label for=role>Role</label> <select id=role><option>Viewer</option><option>Editor</option><option>Admin</option></select><br><br>
<div id=plan role=combobox aria-label="Plan" tabindex=0 style="border:1px solid #999;padding:6px;width:160px"
  onclick="document.getElementById('plans').hidden=false">Pick a plan</div>
<ul id=plans role=listbox hidden>
  <li role=option onclick="plan.textContent='Free';plans.hidden=true">Free</li>
  <li role=option onclick="plan.textContent='Pro';plans.hidden=true">Pro</li>
</ul>
<label><input type=checkbox id=agree> Agree to terms</label><br><br>
<label for=avatar>Avatar</label> <input type=file id=avatar><br><br>
<button id=pick onclick="const i=document.createElement('input');i.type='file';i.onchange=()=>{window.picked=i.files[0].name};i.click()">Pick file</button>
<button onclick="const $=(id)=>document.getElementById(id);window.result={email:$('email').value,role:$('role').value,plan:$('plan').textContent,agree:$('agree').checked,avatar:$('avatar').files[0]?.name,picked:window.picked}">Submit</button>
</body>`;
// The fake backend's signing key and pairing.
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const rawPublic = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
const pair = { pair_id: randomUUID(), kid: "k1", user_id: "user-1", machine_id: "machine-1", browser_install_id: null };
const signToken = (claims) => {
  const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${body}.${edSign(null, Buffer.from(body), privateKey).toString("base64url")}`;
};
const mint = (session_id, extra = {}, scope = "drive") => {
  const now = Math.floor(Date.now() / 1000);
  return signToken({ v: 1, aud: "molt-browser", scope, ...pair, session_id, iat: now, exp: now + 300, ...extra });
};
const leaseFor = (session) => `lease-${session}`;
// What the extension is signed in with, and the connect tokens the fake
// platform knows: one for the same account, one for another.
const extToken = "ext-token-user-1";
const connectTokens = { "connect-ok": "user-1", "connect-other": "user-2" };
let lastRequest = null;
let auth = null;
const authBearer = (req) => {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  try {
    return JSON.parse(Buffer.from(token.split(".")[0], "base64url")).typ === "molt-browser" ? token : null;
  } catch {
    return null;
  }
};

async function platformVerify(req, body, res) {
  res.setHeader("content-type", "application/json");
  const deny = (status, code) => {
    res.statusCode = status;
    res.end(JSON.stringify({ valid: false, error: { code, message: code } }));
  };
  // Auth's pair (S98): checked with auth's keys, install included.
  const bearer = authBearer(req);
  if (bearer) {
    const r = await auth.verifyPair(bearer, JSON.parse(body).token);
    if (r.ok) {
      pair.pair_id = r.ok.connection.request_id;
      pair.user_id = r.ok.connection.user_id;
      pair.browser_install_id = r.ok.connection.browser_install_id;
      return res.end(JSON.stringify(r.ok));
    }
    return r.error === "bad_extension_token" ? deny(401, "signed_out") : deny(r.error === "bad_connect_token" ? 401 : 403, r.error);
  }
  if (req.headers.authorization !== `Bearer ${extToken}`) return deny(401, "signed_out");
  // The app's token names another Chrome install (auth's pair, S98).
  if (JSON.parse(body).token === "connect-install") return deny(403, "install_mismatch");
  const owner = connectTokens[JSON.parse(body).token];
  if (!owner) return deny(401, "bad_connect_token");
  if (owner !== "user-1") return deny(403, "account_mismatch");
  pair.pair_id = lastRequest.request_id;
  pair.user_id = "user-1";
  pair.browser_install_id = lastRequest.browser_install_id;
  res.end(JSON.stringify({
    valid: true,
    user: { id: "user-1", email: "e2e@molt.test", name: "E2E" },
    connection: {
      user_id: "user-1", machine_id: pair.machine_id, machine_name: "e2e", request_id: lastRequest.request_id,
      browser_install_id: lastRequest.browser_install_id, kid: pair.kid, public_key: rawPublic,
    },
  }));
}

const server = createServer((req, res) => {
  if (req.url === "/api/browser/status" && req.method === "POST") {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      res.setHeader("content-type", "application/json");
      if (req.headers.origin || req.headers.referer || req.headers["sec-fetch-site"] || req.headers["x-molt-browser-client"] !== "1") {
        res.statusCode = 403;
        return res.end(JSON.stringify({ usable: false }));
      }
      const p = JSON.parse(body || "{}");
      const validLease = p.session_id && p.lease === leaseFor(p.session_id);
      const validPair =
        pair.browser_install_id &&
        p.pair_id === pair.pair_id &&
        p.kid === pair.kid &&
        p.public_key === rawPublic &&
        p.browser_install_id === pair.browser_install_id;
      const validReq =
        lastRequest &&
        !pair.browser_install_id &&
        p.request_id === lastRequest.request_id &&
        p.browser_install_id === lastRequest.browser_install_id;
      if (!validLease && !validPair && !validReq) {
        res.statusCode = 401;
        return res.end(JSON.stringify({ usable: false }));
      }
      if (validReq && !validPair) {
        return res.end(JSON.stringify({
          usable: false,
          code: "waiting_for_allow",
          message: "Chrome asked to connect, but Allow has not been clicked in the Molt app yet.",
          fix: "Click Allow in the Molt app on e2e.",
          machine_name: "e2e",
          pending_request: true,
        }));
      }
      if (!pair.browser_install_id) {
        return res.end(JSON.stringify({ usable: false, code: "unpaired", message: "Not connected", machine_name: "e2e" }));
      }
      return res.end(JSON.stringify({
        usable: true,
        code: "connected",
        message: "Connected to e2e. Agents can use this browser.",
        machine_name: "e2e",
        pending_request: false,
      }));
    });
    return;
  }
  if (req.url === "/grant" && req.method === "POST") {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const { session_id, lease } = JSON.parse(body);
      res.setHeader("content-type", "application/json");
      if (!pair.browser_install_id || lease !== leaseFor(session_id)) {
        res.statusCode = 403;
        return res.end(JSON.stringify({ error: { code: "bad_lease", message: "no grant" } }));
      }
      res.end(JSON.stringify({ grant: mint(session_id) }));
    });
    return;
  }
  // The platform's redirect login, already signed in: back to return_url
  // with a platform token, the way its page does it.
  if (req.url.startsWith("/auth/redirect")) {
    const returnUrl = new URL(req.url, base).searchParams.get("return_url");
    res.setHeader("content-type", "text/html");
    return res.end(`<script>const u = new URL(${JSON.stringify(returnUrl)}); u.searchParams.set("token", ${JSON.stringify("platform-jwt-user-1")}); location.href = u.toString();</script>`);
  }
  if (req.url === "/api/browser/session" && req.method === "POST") {
    res.setHeader("content-type", "application/json");
    if (req.headers.authorization !== "Bearer platform-jwt-user-1") {
      res.statusCode = 401;
      return res.end(JSON.stringify({ valid: false, error: { code: "unauthenticated", message: "Sign in to Molt first" } }));
    }
    return res.end(JSON.stringify({ token: extToken, expires_at: Math.floor(Date.now() / 1000) + 3600, user: { id: "user-1", email: "e2e@molt.test", name: "E2E" } }));
  }
  if (req.url === "/api/browser/verify" && req.method === "POST") {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => platformVerify(req, body, res));
    return;
  }
  if (req.url === "/api/ping") return res.end(JSON.stringify({ pong: true }));
  if (req.url === "/form") {
    res.setHeader("content-type", "text/html");
    return res.end(form);
  }
  if (req.url === "/two") return res.end("<title>Two</title><p>second page</p>");
  res.setHeader("content-type", "text/html");
  res.end(page);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;
mkdirSync(state, { recursive: true });
writeFileSync(join(state, "local_backend.json"), JSON.stringify({ port: server.address().port }));
const authServer = createServer((req, res) => {
  // Keep the sign-in pending until the popup's app code has been checked.
  if (req.url.startsWith("/v1/sign-in/dev?")) {
    res.setHeader("content-type", "text/html");
    return res.end("<title>Molt Auth</title><p>Enter the app code.</p>");
  }
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => auth.node(req, res, body));
});
await new Promise((r) => authServer.listen(0, "127.0.0.1", r));
auth = await fakeAuth({ base: `http://127.0.0.1:${authServer.address().port}`, users: { "user-sealed": "sealed@molt.test" } });

const proc = spawn(
  chrome,
  [
    `--user-data-dir=${profile}`,
    "--remote-debugging-pipe",
    "--enable-unsafe-extension-debugging",
    "--no-first-run",
    "--no-default-browser-check",
    // A test profile never touches the macOS Keychain.
    "--use-mock-keychain",
    "--window-size=1200,800",
    ...(headed ? ["--window-position=3000,3000"] : ["--headless=new"]),
    "about:blank",
  ],
  // Chrome passes its environment to the native host; the test host must
  // never see the user's own browser.
  { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], env }
);
proc.stderr.on("data", () => {});

let nextId = 0;
const pending = new Map();
let buf = "";
proc.stdio[4].on("data", (chunk) => {
  buf += chunk;
  let i;
  while ((i = buf.indexOf("\0")) >= 0) {
    const msg = JSON.parse(buf.slice(0, i));
    buf = buf.slice(i + 1);
    if (!msg.id && process.env.DEBUG && /Runtime\.(consoleAPICalled|exceptionThrown)/.test(msg.method)) {
      console.log("[sw]", JSON.stringify(msg.params).slice(0, 600));
    }
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  }
});
const cdp = (method, params = {}, sessionId) =>
  new Promise((res, rej) => {
    const id = ++nextId;
    pending.set(id, (m) => (m.error ? rej(new Error(`${method}: ${m.error.message}`)) : res(m.result)));
    proc.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
  });

let failures = 0;
const sessionEnv = (session) => ({ MOLTCODE_SESSION_ID: session, MOLT_BROWSER_LEASE: leaseFor(session), MOLT_BROWSER_GRANT_URL: `${base}/grant` });
// Async on purpose: the test page is served from this process.
const runCli = (args, extraEnv = sessionEnv("e2e-main"), timeout = 30000) =>
  new Promise((resolve) => {
    execFile(bin, args, { env: { ...env, ...extraEnv }, encoding: "utf8", timeout }, (err, stdout, stderr) => {
      console.log(`$ molt-browser ${args.join(" ")}\n${(stdout + stderr).trim()}\n`);
      resolve(err ? null : stdout.trim());
    });
  });
const cli = (...args) => runCli(args);
const cliAs = (session, ...args) => runCli(args, sessionEnv(session));
// A raw socket client, the way any same-user process could talk to the host.
const raw = (req) =>
  new Promise((resolve) => {
    const sock = netConnect(join(state, "bridge.sock"));
    let out = "";
    sock.on("data", (c) => (out += c));
    sock.on("end", () => resolve(JSON.parse(out)));
    sock.write(JSON.stringify(req) + "\n");
  });
const expect = (ok, what) => {
  console.log(ok ? `ok   ${what}` : `FAIL ${what}`);
  if (!ok) failures++;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

try {
  const { id: extId } = await cdp("Extensions.loadUnpacked", { path: join(root, "extension") });
  expect(extId === "gajikdfpamklabiiaonmdeamjabehoig", `extension loaded with the pinned id (${extId})`);
  (await cli("setup"));
  if (process.env.DEBUG) {
    await sleep(500);
    const { targetInfos } = await cdp("Target.getTargets");
    const sw = targetInfos.find((t) => t.type === "service_worker" && t.url.includes(extId));
    const { sessionId } = await cdp("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
    await cdp("Runtime.enable", {}, sessionId);
  }

  let status = null;
  for (let i = 0; i < 20 && !status; i++) {
    await sleep(1000);
    status = (await cli("status"));
  }
  expect(status?.includes("connected ("), "bridge connects");
  expect(status?.includes("not connected."), "status reports an unconnected extension");

  // Nothing drives an unconnected browser, grant or not.
  expect((await raw({ method: "tabs" })).error?.code === "unpaired", "raw socket command is rejected before connecting");
  expect((await raw({ method: "tabs", grant: mint("x") })).error?.code === "unpaired", "a grant is useless before connecting");
  expect((await runCli(["tabs"], {})) === null, "the CLI outside a Molt session has no grant");

  // Point the extension at the fake platform.
  const swEval = async (expression) => {
    const { targetInfos } = await cdp("Target.getTargets");
    const sw = targetInfos.find((t) => t.type === "service_worker" && t.url.includes(extId));
    const { sessionId } = await cdp("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
    const r = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
    await cdp("Target.detachFromTarget", { sessionId }).catch(() => {});
    return r.result?.value;
  };
  await swEval(`chrome.storage.local.set({ platformUrl: ${JSON.stringify(base)} })`);
  // The popup's steps: signed in, Connect enabled.
  let popupTarget, popup;
  const openPopup = async () => {
    ({ targetId: popupTarget } = await cdp("Target.createTarget", { url: `chrome-extension://${extId}/popup.html` }));
    ({ sessionId: popup } = await cdp("Target.attachToTarget", { targetId: popupTarget, flatten: true }));
  };
  await openPopup();
  const inPopup = async (expression) =>
    (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, popup)).result?.value;
  // SHOTS=dir saves the popup at each step.
  const shot = async (name) => {
    if (!process.env.SHOTS) return;
    const h = await inPopup("document.body.scrollHeight");
    const { data } = await cdp("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: 320, height: h, scale: 2 } }, popup);
    mkdirSync(process.env.SHOTS, { recursive: true });
    writeFileSync(join(process.env.SHOTS, `${name}.png`), Buffer.from(data, "base64"));
  };
  const waitPopup = async (expression, tries = 20) => {
    for (let i = 0; i < tries; i++) {
      if (await inPopup(expression)) return true;
      await sleep(250);
    }
    return false;
  };
  expect(await waitPopup(`!document.getElementById("sign-in").hidden && document.getElementById("connect").disabled`), "popup asks to sign in before Connect");
  await shot("1-sign-in");

  // A site navigating to the return page with its own token signs nobody in.
  const signedInUrl = `chrome-extension://${extId}/signed-in.html`;
  const { targetId: forgedTab } = await cdp("Target.createTarget", { url: `${signedInUrl}?state=forged&token=platform-jwt-user-1` });
  const { sessionId: forgedSession } = await cdp("Target.attachToTarget", { targetId: forgedTab, flatten: true });
  await sleep(1000);
  const forgedText = (await cdp("Runtime.evaluate", { expression: "document.body.innerText", returnByValue: true }, forgedSession)).result.value;
  expect(forgedText.includes("not started from the Molt extension"), "a sign-in the extension did not start is refused");
  await cdp("Target.closeTarget", { targetId: forgedTab });
  expect(await waitPopup(`!document.getElementById("sign-in").hidden`), "still signed out after the forged return");

  // Sign in: a tab to the platform, back to signed-in.html, token traded.
  const before = new Set((await cdp("Target.getTargets")).targetInfos.map((t) => t.targetId));
  await inPopup(`document.getElementById("sign-in").click()`);
  expect(await waitPopup(`document.getElementById("account-detail").textContent.includes("e2e@molt.test")`), "popup shows the signed-in account");
  const returned = (await cdp("Target.getTargets")).targetInfos.find((t) => !before.has(t.targetId) && t.url.startsWith(signedInUrl));
  expect(returned && !returned.url.includes("token="), "the return page drops the token from its URL");
  if (returned) await cdp("Target.closeTarget", { targetId: returned.targetId });
  const stored = await swEval(`chrome.storage.local.get("account").then((s) => s.account.token)`);
  expect(stored === extToken, "only the browser-only token is stored");
  expect(await waitPopup(`!document.getElementById("connect").hidden && !document.getElementById("connect").disabled`), "popup offers Connect");
  await shot("2-connect");

  // Chrome asks, the app picks the request up, and answers. First a denial,
  // then a token for another account, then the real one.
  const ask = async () => {
    const watching = runCli(["watch", "--json", "--timeout", "10"], {}, 20000);
    await sleep(300);
    await inPopup(`document.getElementById("connect").click()`);
    const got = JSON.parse((await watching) || "{}").request;
    if (got) lastRequest = got;
    return got;
  };
  let request = await ask();
  expect(request?.user?.id === "user-1" && request?.user?.email === "e2e@molt.test" && request?.browser_install_id, "watch gets Chrome's connect request with its account");
  expect(await waitPopup(`document.getElementById("connect-waiting").textContent.includes("Allow")`), "popup waits for Allow in the Molt app");
  await shot("3-waiting");
  await runCli(["connect", JSON.stringify({ request_id: request.request_id, denied: true })], {});
  expect(await waitPopup(`document.getElementById("connect-error").textContent.includes("Declined")`), "a denial shows in the popup");
  expect((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: rawPublic, token: "connect-ok" })], {})) === null, "a denied request cannot be accepted afterwards");

  request = await ask();
  expect((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: rawPublic, token: "connect-other" })], {})) === null, "a connect token for another account is refused");
  expect(await waitPopup(`document.getElementById("connect-error").textContent.includes("account_mismatch")`), "the account mismatch shows in the popup");
  await shot("4-refused");
  expect((await raw({ method: "tabs", grant: mint("x") })).error?.code === "unpaired", "a refused connect pairs nothing");

  request = await ask();
  const intruderKey = generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  expect((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: intruderKey, token: "connect-ok" })], {})) === null, "a key other than the one the platform signed is refused");

  // A connect token made for another Chrome install: the sign-in stays and
  // the popup asks to connect again, Connect beside it.
  request = await ask();
  expect((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: rawPublic, token: "connect-install" })], {})) === null, "a connect token for another Chrome install is refused");
  expect(
    await waitPopup(`(() => { const n = document.getElementById("connect-again"), c = document.getElementById("connect"); return !n.hidden && n.textContent.startsWith("Connect the Molt app again") && !c.hidden && !c.disabled && document.getElementById("connect-error").hidden; })()`),
    "the popup asks to connect the Molt app again, with Connect"
  );
  expect(await inPopup(`document.getElementById("account-detail").textContent.includes("e2e@molt.test")`), "the sign-in stays");
  await shot("4b-connect-again");

  request = await ask();
  const ack = JSON.parse((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: rawPublic, token: "connect-ok" })], {})) || "{}");
  expect(ack.connected && ack.request_id === request.request_id && ack.user_id === "user-1" && ack.browser_install_id === request.browser_install_id && ack.machine_id === pair.machine_id, "Allow + platform verify connects this browser");
  pair.pair_id = request.request_id;
  pair.browser_install_id = ack.browser_install_id;
  expect((await cli("status"))?.includes("connected as e2e@molt.test"), "status shows the connected account");
  expect(await waitPopup(`document.getElementById("connect-detail").textContent.includes("Connected to e2e")`), "popup shows the connection");
  expect(await inPopup(`document.getElementById("connect-again").hidden`), "the new connection clears the ask");
  expect(!(await swEval(`chrome.storage.local.get("reconnect").then((s) => s.reconnect)`)), "and its stored flag");
  await shot("5-connected");
  await cdp("Target.closeTarget", { targetId: popupTarget });

  expect((await raw({ method: "tabs" })).error?.code === "no_grant", "raw socket command without a grant is rejected after pairing");
  expect((await raw({ method: "tabs", grant: mint("x", { user_id: "user-2" }) })).error?.code === "wrong_user", "a grant for another user is rejected");
  expect((await raw({ method: "tabs", grant: mint("x", { iat: 1, exp: 100 }) })).error?.code === "grant_expired", "an expired grant is rejected");
  expect((await raw({ method: "tabs", grant: mint("x") })).ok === true, "a valid grant drives");
  expect((await cli("snapshot")) === null, "no agent tab never falls back to the user's foreground tab");

  if (!process.env.FORM_ONLY) {
  const opened = (await cli("open", `${base}/`, ...(process.env.FOCUS ? ["--focus"] : [])));
  expect(opened?.includes("opened tab"), "open creates a tab");
  const tabId = opened?.match(/tab (\d+)/)?.[1];

  let snap = (await cli("snapshot"));
  expect(/\[g1:e\d+\] textbox "Your name"/.test(snap || ""), "snapshot lists the input with a ref");
  expect(/offscreen/.test(snap || ""), "snapshot reports offscreen elements");
  const input = snap.match(/\[(g1:e\d+)\] textbox/)[1];
  const button = snap.match(/\[(g1:e\d+)\] button "Greet"/)[1];

  const typed = await cli("type", input, "Stewie");
  expect(typed?.includes("typed 6"), "type into ref");
  expect(/\[g2:e\d+\] textbox "Your name" value="Stewie"/.test(typed || ""), "an action prints the page with fresh refs");
  expect((await cli("click", button)) === null, "refs from before an action are stale afterwards");
  expect((await cli("click", "Greet"))?.includes('clicked button "Greet"'), "click by visible name");
  const h = (await cli("eval", "document.getElementById('h').textContent"));
  expect(h === '"Hello, Stewie"', "trusted click ran the page handler");

  snap = await cli("snapshot");
  const fresh = snap.match(/\[(g\d+:e\d+)\] button "Greet"/)[1];
  expect((await cli("click", fresh, "--no-page")) !== null, "a ref from the latest output works");

  const shot = (await cli("screenshot", "--json"));
  const capture = shot && JSON.parse(shot);
  expect(capture?.width > 0 && existsSync(capture.path), "screenshot writes a PNG with a capture id");

  expect((await cli("upload", "--selector", "#file", join(root, "icon.png")))?.includes("attached 1 file"), "upload to a hidden file input");
  expect((await cli("eval", "document.title")) === '"got icon.png"', "page saw the uploaded file");

  const consoleOut = (await cli("console"));
  expect(consoleOut?.includes("clicked 42"), "console captured page logs");
  expect((await cli("eval", "Boolean(document.querySelector('link[data-molt-agent-favicon]'))")) === "true", "controlled tab has the agent favicon");
  const net = (await cli("network", "--filter", "/api/"));
  expect(net?.includes("/api/ping") && net.includes('"status":200'), "network captured the fetch");

  const scrolled = await cli("scroll", "down", "--pages", "2");
  expect(scrolled?.includes("scrolled down"), "scroll");
  await sleep(1500);
  const y = scrolled?.match(/to (\d+)\//)?.[1];
  expect((await cli("eval", "Math.round(scrollY)")) === y, "scroll lands once (no replayed wheel events)");
  expect((await cli("press", "Tab"))?.includes("pressed Tab"), "press key");
  expect((await cli("navigate", `${base}/two`))?.includes("Two"), "navigate");
  expect((await cli("text"))?.includes("second page"), "text");
  expect((await cli("back"))?.includes("went back"), "back");

  // The overlay stays visible after actions; capture it from outside.
  snap = (await cli("snapshot"));
  const greet = snap.match(/\[(g\d+:e\d+)\] button "Greet"/)[1];
  (await cli("click", greet));
  const { targetInfos } = await cdp("Target.getTargets");
  const target = targetInfos.find((t) => t.type === "page" && t.url.startsWith(base));
  const { sessionId } = await cdp("Target.attachToTarget", { targetId: target.targetId, flatten: true });
  const png = await cdp("Page.captureScreenshot", { format: "png" }, sessionId);
  const overlayShot = join(state, "overlay.png");
  writeFileSync(overlayShot, Buffer.from(png.data, "base64"));
  console.log(`overlay screenshot: ${overlayShot}`);

  // Stop from the page's pill equivalent: the popup/overlay message path.
  expect((await cli("tabs"))?.includes(" molt"), "tabs marks the agent tab");
  expect((await cli("release"))?.includes(`released tab ${tabId}`), "release detaches");
  const iconAfter = await cdp("Runtime.evaluate", { expression: "Boolean(document.querySelector('link[data-molt-agent-favicon]'))", returnByValue: true }, sessionId);
  expect(iconAfter.result.value === false, "release restores the page favicon");
  await cdp("Target.activateTarget", { targetId: target.targetId });
  // Off by default since 0.4.2: only "Protect the tab I'm viewing" refuses it.
  await swEval(`chrome.storage.local.set({ protectForeground: true })`);
  expect((await cli("click", "--tab", tabId, "Greet")) === null, "with protection on, the user's foreground tab refuses an agent click");
  await swEval(`chrome.storage.local.set({ protectForeground: false })`);

  }
  // A whole form in three calls: open, fill, click. No snapshot, no refs,
  // no OS file picker.
  const formTab = (await cli("open", `${base}/form`, "--no-page"))?.match(/tab (\d+)/)?.[1];
  // The agent's tab stays in the background: another tab is in front, and
  // the form tab is hidden before the agent touches it. Checked from outside
  // (raw DevTools), since attaching changes what the page reports.
  const { targetInfos: pages } = await cdp("Target.getTargets");
  const front = pages.find((t) => t.type === "page" && !t.url.includes("/form"));
  const formTarget = pages.find((t) => t.type === "page" && t.url.includes("/form"));
  await cdp("Target.activateTarget", { targetId: front.targetId });
  await sleep(300);
  const visibility = async (target) => {
    const { sessionId } = await cdp("Target.attachToTarget", { targetId: target.targetId, flatten: true });
    const r = await cdp("Runtime.evaluate", { expression: "document.visibilityState", returnByValue: true }, sessionId);
    await cdp("Target.detachFromTarget", { sessionId });
    return r.result.value;
  };
  if (headed) expect((await visibility(formTarget)) === "hidden", "the agent's tab starts hidden in the background");
  const filled = await cli("fill", "--tab", formTab, "Email", "sam@x.com", "Role", "Admin", "Plan", "Pro", "Agree to terms", "true", "Avatar", join(root, "icon.png"), "Pick file", join(root, "icon.png"));
  expect(filled?.includes("filled 6 field(s)"), "one fill: text, select, custom dropdown, checkbox, file input and upload button");
  expect(filled?.includes('via button "Pick file"'), "the upload button's file chooser is intercepted, no OS picker");
  expect(/\[g\d+:e\d+\] button "Submit"/.test(filled || ""), "fill prints the page afterwards");
  await cli("click", "--tab", formTab, "Submit", "--no-page");
  const result = JSON.parse((await cli("eval", "--tab", formTab, "JSON.stringify(window.result)")) || '""');
  const got = result ? JSON.parse(result) : {};
  if (headed) expect((await visibility(front)) === "visible", "the user's tab stayed in front the whole time");
  expect(got.email === "sam@x.com" && got.role === "Admin" && got.plan === "Pro" && got.agree === true, "form values landed");
  expect(got.avatar === "icon.png" && got.picked === "icon.png", "both uploads landed without a file picker");
  const ambiguous = await cli("click", "--tab", formTab, "i");
  expect(ambiguous === null, "an ambiguous name is refused instead of guessed");

  // Two Molt sessions must not redirect each other's default tab.
  const tabA = (await cliAs("session-a", "open", `${base}/two`))?.match(/tab (\d+)/)?.[1];
  const tabB = (await cliAs("session-b", "open", `${base}/form`))?.match(/tab (\d+)/)?.[1];
  expect(tabA && tabB && tabA !== tabB, "agents open independent background tabs");
  expect((await cliAs("session-a", "snapshot"))?.includes(`tab ${tabA}`), "session A retains its tab");
  expect((await cliAs("session-b", "snapshot"))?.includes(`tab ${tabB}`), "session B retains its tab");
  expect((await cliAs("session-b", "snapshot", "--tab", tabA)) === null, "another agent cannot claim session A's tab");
  const tabA2 = (await cliAs("session-a", "open", `${base}/form`))?.match(/tab (\d+)/)?.[1];
  expect(tabA2 && tabA2 !== tabA, "a session can open a second tab");
  expect((await cliAs("session-b", "snapshot", "--tab", tabA)) === null, "the first tab stays owned after a second open");
  const spoof = await raw({ method: "snapshot", params: { tab: Number(tabA), session: "session-a" }, grant: mint("session-b") });
  expect(spoof.error?.code === "tab_in_use", "a spoofed params.session cannot claim another session's tab");

  // close: refuses another session's tab, closes own tab (by --tab and by default),
  // and cleans up ownership so the closed tab disappears and default state resets.
  const closeOther = await raw({ method: "close", params: { tab: Number(tabA) }, grant: mint("session-b") });
  expect(closeOther.error?.code === "tab_in_use", "another agent cannot close session A's tab");
  expect((await cliAs("session-a", "close", "--tab", tabA))?.includes(`closed tab ${tabA}`), "session A can close an explicit tab it owns");
  const tabsAfterA = JSON.parse((await cli("tabs", "--json")) || "{}").tabs || [];
  expect(!tabsAfterA.some((t) => String(t.id) === tabA), "closed tab is removed from Chrome");
  expect((await cliAs("session-a", "snapshot"))?.includes(`tab ${tabA2}`), "closing an earlier tab preserves session A's default tab");
  expect((await cliAs("session-a", "close"))?.includes(`closed tab ${tabA2}`), "close without --tab closes session A's default tab");
  expect((await cliAs("session-a", "close")) === null, "close after closing the default tab fails with no_agent_tab");
  expect((await cliAs("session-b", "close"))?.includes(`closed tab ${tabB}`), "session B can close its own default tab");
  const tabsAfterAll = JSON.parse((await cli("tabs", "--json")) || "{}").tabs || [];
  expect(!tabsAfterAll.some((t) => String(t.id) === tabA2 || String(t.id) === tabB), "all closed agent tabs are gone");

  // Sign-out in Molt: a signed revoke drops the pairing, and old grants die.
  const oldGrant = mint("e2e-main");
  const now = Math.floor(Date.now() / 1000);
  const revokeClaims = { v: 1, aud: "molt-browser", scope: "revoke", ...pair, iat: now, exp: now + 300 };
  const intruder = generateKeyPairSync("ed25519").privateKey;
  const forgedBody = Buffer.from(JSON.stringify(revokeClaims)).toString("base64url");
  const forged = `${forgedBody}.${edSign(null, Buffer.from(forgedBody), intruder).toString("base64url")}`;
  expect((await raw({ method: "unpair", params: { token: forged } })).error?.code === "bad_grant", "a revoke signed by another key is rejected");
  expect((await cli("unpair", mint("e2e-main"))) === null, "a drive grant cannot unpair");
  const revoke = signToken(revokeClaims);
  expect((await cli("unpair", revoke))?.includes('"unpaired":true'), "a signed revoke unpairs");
  expect((await raw({ method: "tabs", grant: oldGrant })).error?.code === "unpaired", "a grant from before sign-out is dead");

  // The plugin updates under a running Chrome: a newer CLI rewrites the
  // launcher, the old host exits, Chrome starts the new one, and both the
  // CLI and the extension say the extension is older than Molt expects.
  const next = join(tmp, "next", "molt-browser");
  mkdirSync(join(tmp, "next"), { recursive: true });
  await new Promise((r, j) =>
    execFile("go", ["build", "-ldflags", "-X main.version=9.9.9", "-o", next, "."], { cwd: root }, (e) => (e ? j(e) : r()))
  );
  const statusJson = async (exe) =>
    new Promise((r) => execFile(exe, ["status", "--json"], { env }, (_e, out) => r(JSON.parse(out || "{}"))));
  await openPopup();
  const updated = await statusJson(next);
  expect(updated.update === "available" && updated.expected?.version === "9.9.9", "a newer plugin reports the extension as outdated");
  expect(await waitPopup(`!document.getElementById("update").hidden && document.getElementById("update-detail").textContent.includes("v9.9.9")`, 120), "the popup says Molt expects the newer extension");
  expect((await inPopup(`document.getElementById("update-button").textContent`)) === "Reload extension", "an unpacked build offers a reload");
  expect((await swEval(`chrome.action.getBadgeText({})`)) === "!", "the toolbar icon carries the update badge");
  await shot("6-update-available");
  // Back to the matching plugin: the notice clears.
  expect((await statusJson(bin)).update === "none", "the matching plugin sees no update");
  expect(await waitPopup(`document.getElementById("update").hidden`, 120), "the popup notice clears once the plugin matches again");
  expect((await swEval(`chrome.action.getBadgeText({})`)) === "", "the badge clears");

  // -- A build that carries Molt Auth (S220, 0.4.3) ---------------------------
  // Everything above ran as a build with no auth: auth heard nothing.
  expect(auth.requests.length === 0, `a build with no auth never reaches it (${auth.requests.length} requests)`);
  await inPopup(`document.getElementById("sign-out").click()`);
  expect(await waitPopup(`!document.getElementById("sign-in").hidden`), "signed out");
  // Point it at auth, as a packaged build's pins do: the first screen signs
  // in there and no longer offers the platform's login.
  await swEval(`chrome.storage.local.set({ authUrl: ${JSON.stringify(auth.base)}, authKeys: ${JSON.stringify(auth.keysText)} })`);
  await cdp("Target.closeTarget", { targetId: popupTarget });
  await openPopup();
  expect(
    await waitPopup(`!document.getElementById("auth-dev").hidden && document.getElementById("sign-in").hidden && document.getElementById("account-detail").textContent.includes("Molt Auth")`),
    "a build with auth offers Molt Auth's sign-in from the popup's first screen"
  );
  expect(auth.requests.length === 0, "and nothing has reached auth before the person chooses");
  await shot("7-auth-choose");
  const beforeAuth = new Set((await cdp("Target.getTargets")).targetInfos.map((t) => t.targetId));
  expect(await inPopup(`!document.getElementById("auth-copy")?.getClientRects().length`), "Copy code is hidden before sign-in starts");
  await inPopup(`document.getElementById("auth-dev").click()`);
  expect(await waitPopup(`!document.getElementById("auth-waiting").hidden &&
    document.getElementById("auth-waiting").textContent.includes("Enter")`), "the pending sign-in shows an app code");
  expect(await inPopup(`!!document.getElementById("auth-copy")?.getClientRects().length`), "the sign-in code has a Copy code button");
  const [[signInId, { code }]] = auth.signIns;
  // Headless Chrome has a private clipboard. Leave the system clipboard alone
  // when running this test with a visible window.
  if (headed) await inPopup(`navigator.clipboard.writeText = async (text) => { window.copiedCode = text; }`);
  await cdp("Page.bringToFront", {}, popup);
  const clickCopy = `document.getElementById("auth-copy").click()`;
  await cdp("Runtime.evaluate", { expression: clickCopy, userGesture: true }, popup);
  expect(await waitPopup(`document.getElementById("auth-copy-status").textContent === "Copied."`), "the popup confirms the code was copied");
  if (!headed) {
    await cdp("Browser.grantPermissions", { origin: `chrome-extension://${extId}`, permissions: ["clipboardReadWrite"] });
  }
  const copied = await inPopup(headed ? "window.copiedCode" : "navigator.clipboard.readText()");
  expect(copied === code, "Copy code writes the exact app code to the clipboard");
  await shot("10-auth-copy-code");
  await inPopup(`navigator.clipboard.writeText = async () => { throw new DOMException("Denied", "NotAllowedError"); }`);
  await inPopup(clickCopy);
  expect(await waitPopup(`document.getElementById("auth-copy-status").textContent.includes("copy it manually")`), "the popup offers manual copying if clipboard access fails");
  expect(auth.complete(signInId), "Molt Auth completes the pending sign-in");
  expect(
    await waitPopup(`document.getElementById("account-detail").textContent.includes("sealed@molt.test")`, 60),
    "auth's page finishes, and the poll signs the extension in at auth with its own device"
  );
  expect(await inPopup(`document.getElementById("auth-code-row").hidden &&
    !document.getElementById("auth-copy-status").textContent`), "the code and clipboard feedback clear after sign-in");
  for (const t of (await cdp("Target.getTargets")).targetInfos.filter((t) => !beforeAuth.has(t.targetId) && t.type === "page")) {
    await cdp("Target.closeTarget", { targetId: t.targetId }).catch(() => {});
  }
  const starts = auth.requests.filter((r) => r.path === "/v1/sign-in/start").length;
  const tokens = auth.requests.filter((r) => r.path === "/v1/browser/extension-token").length;
  expect(starts === 1 && tokens === 1, `one sign-in and one extension token at auth (${starts}, ${tokens})`);
  const authAccount = await swEval(`chrome.storage.local.get(["account", "authSession"]).then((s) => ({ auth: s.account?.auth, user: s.account?.user?.id, typ: JSON.parse(atob(s.account.token.split(".")[0].replace(/-/g, "+").replace(/_/g, "/"))).typ, keys: Object.keys(s.authSession || {}).sort().join(",") }))`);
  expect(authAccount?.auth === true && authAccount.user === "user-sealed" && authAccount.typ === "molt-browser", "the stored token is auth's molt-browser token for that account");
  expect(authAccount?.keys === "device_id,email,sid,user_id", "no session token is kept, only its ids");
  const nonExtractable = await swEval(`new Promise((ok) => { const r = indexedDB.open("molt-auth"); r.onsuccess = () => { const g = r.result.transaction("kv").objectStore("kv").get("device"); g.onsuccess = () => ok(g.result.sig.privateKey.extractable === false && g.result.enc.privateKey.extractable === false); }; })`);
  expect(nonExtractable === true, "the device keys are non-extractable CryptoKeys in IndexedDB");

  // The app's connect token, from auth (browser_pairing.ex asks it there).
  const appToken = await auth.appDevice("user-sealed");
  request = await ask();
  expect(request?.user?.id === "user-sealed" && request?.user?.email === "sealed@molt.test", "watch gets the request with the auth account");
  const wrongInstall = await appToken({ machine_id: pair.machine_id, request_id: request.request_id, browser_install_id: "another-install", kid: pair.kid, public_key: rawPublic, machine_name: "e2e" });
  expect((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: rawPublic, token: wrongInstall })], {})) === null, "auth's connect token for another Chrome install is refused (install_mismatch)");
  expect(
    await waitPopup(`(() => { const n = document.getElementById("connect-again"), c = document.getElementById("connect"); return !n.hidden && !c.hidden && !c.disabled; })()`),
    "the popup asks to connect the Molt app again after auth's install_mismatch"
  );
  expect(await inPopup(`document.getElementById("account-detail").textContent.includes("sealed@molt.test")`), "the auth sign-in stays");
  await shot("8-auth-connect-again");
  request = await ask();
  const rightInstall = await appToken({ machine_id: pair.machine_id, request_id: request.request_id, browser_install_id: request.browser_install_id, kid: pair.kid, public_key: rawPublic, machine_name: "e2e" });
  const authAck = JSON.parse((await runCli(["connect", JSON.stringify({ request_id: request.request_id, kid: pair.kid, public_key: rawPublic, token: rightInstall })], {})) || "{}");
  expect(authAck.connected && authAck.user_id === "user-sealed" && authAck.machine_id === pair.machine_id, "auth's pair, verified at the platform, connects this browser");
  Object.assign(pair, { pair_id: request.request_id, user_id: "user-sealed", browser_install_id: authAck.browser_install_id });
  expect((await raw({ method: "tabs", grant: mint("x") })).ok === true, "the app's grant drives the browser paired through auth");
  expect(await waitPopup(`document.getElementById("connect-detail").textContent.includes("Connected to e2e")`), "popup shows the connection");
  await shot("9-auth-connected");
  const sid = await swEval(`chrome.storage.local.get("authSession").then((s) => s.authSession.sid)`);
  await inPopup(`document.getElementById("sign-out").click()`);
  expect(await waitPopup(`!document.getElementById("auth-dev").hidden && document.getElementById("sign-in").hidden`), "signing out in the extension goes back to Molt Auth's first screen");
  for (let i = 0; i < 20 && !auth.revoked.includes(sid); i++) await sleep(250);
  expect(auth.revoked.includes(sid), "ends the auth session at auth");
  expect((await raw({ method: "tabs", grant: mint("x") })).error?.code === "unpaired", "and the pairing");
  await cdp("Target.closeTarget", { targetId: popupTarget });
} finally {
  proc.kill();
  server.close();
  authServer.close();
  await sleep(1000);
  if (failures === 0 && !process.env.KEEP) rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
  else console.log(`kept ${tmp}`);
}
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
