// Real-Chrome end-to-end verification of "One Truth" across:
// 1. Missing Allow step vs Allow granted
// 2. Molt backend restart (port change + down + stale pairing mismatch)
// 3. Chrome restart (auto-reconnect without re-pairing)
// 4. Sleep/wake native host kill + missing bridge.sock self-healing
// 5. Second Chrome profile (unpaired profile yields to paired profile) + run on another computer
//
// Uses isolated throwaway Chrome profiles and --use-mock-keychain; never touches
// the user's real Chrome or ~/.moltcode.
import { spawn, execFile } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign as edSign } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, unlinkSync, existsSync, rmSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir, platform, arch } from "node:os";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const chrome =
  process.env.CHROME ||
  (platform() === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome");
const plat = `${platform()}-${arch() === "arm64" ? "arm64" : "x64"}`;
const bin = join(root, "dist", plat, "molt-browser");
if (!existsSync(bin)) throw new Error(`build first: ${bin} is missing`);

const shortTmp = existsSync("/tmp") ? "/tmp" : tmpdir();
const tmp = mkdtempSync(join(shortTmp, "mb-truth-"));
const profileA = join(tmp, "profileA");
const profileB = join(tmp, "profileB");
const dataDir = join(tmp, "molt-data");
const stateDir = join(dataDir, "plugin-state", "molt-browser");
const hostDirA = join(profileA, "NativeMessagingHosts");
const hostDirB = join(profileB, "NativeMessagingHosts");
mkdirSync(hostDirA, { recursive: true });
mkdirSync(hostDirB, { recursive: true });
mkdirSync(stateDir, { recursive: true });

const env = {
  ...process.env,
  MOLT_DATA_DIR: dataDir,
  MOLT_PLUGIN_DIR: root,
  MOLT_PLUGIN_STATE_DIR: stateDir,
  MOLT_BROWSER_HOST_DIRS: `${hostDirA}:${hostDirB}`,
};

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const rawPublic = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
const extToken = "ext-token-user-1";
const leaseFor = (s) => `lease-${s}`;

let backendState = {
  machineName: "Mac Main Pro",
  machineId: "m-main-pro",
  paired: null, // { pair_id, kid, user_id, browser_install_id }
  pendingRequest: null,
  connectedPeers: [],
};

const signToken = (claims) => {
  const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${body}.${edSign(null, Buffer.from(body), privateKey).toString("base64url")}`;
};

const mint = (session_id) => {
  const now = Math.floor(Date.now() / 1000);
  return signToken({
    v: 1,
    aud: "molt-browser",
    scope: "drive",
    ...backendState.paired,
    machine_id: backendState.machineId,
    session_id,
    iat: now,
    exp: now + 300,
  });
};

function computeAuthenticatedStatus(req, payload) {
  const browserHdr =
    req.headers.origin ||
    req.headers.referer ||
    req.headers["sec-fetch-site"] ||
    req.headers["sec-fetch-mode"] ||
    req.headers["x-molt-browser-client"] !== "1";
  if (browserHdr) {
    return { status: 403, body: { usable: false } };
  }

  const validLease = payload.session_id && payload.lease === leaseFor(payload.session_id);
  const validPair =
    backendState.paired &&
    payload.pair_id === backendState.paired.pair_id &&
    payload.kid === backendState.paired.kid &&
    (payload.status_token
      ? payload.status_token === backendState.paired.status_token
      : payload.public_key === rawPublic && payload.browser_install_id === backendState.paired.browser_install_id);
  const validPending =
    backendState.pendingRequest &&
    payload.request_id === backendState.pendingRequest.request_id &&
    payload.browser_install_id === backendState.pendingRequest.browser_install_id;

  if (!validLease && !validPair && !validPending) {
    return { status: 401, body: { usable: false } };
  }

  const m = backendState.machineName;
  const includePeers = validLease && payload.include_peers === true;

  if (backendState.pendingRequest) {
    return {
      status: 200,
      body: {
        usable: false,
        code: "waiting_for_allow",
        message: "Chrome asked to connect, but Allow has not been clicked in the Molt app yet.",
        fix: `Click Allow in the Molt app on ${m}.`,
        machine_name: m,
        pending_request: true,
        connected_machines: [],
      },
    };
  }
  if (!backendState.paired) {
    if (includePeers && backendState.connectedPeers.length > 0) {
      const peer = backendState.connectedPeers[0];
      return {
        status: 200,
        body: {
          usable: false,
          code: "not_connected_here",
          message: `Chrome is not connected on ${m}, but Chrome is connected on ${peer}.`,
          fix: `Run this browser task on ${peer} (--machine "${peer}"), or open Chrome on ${m} and connect the Molt extension.`,
          machine_name: m,
          pending_request: false,
          connected_machines: backendState.connectedPeers,
        },
      };
    }
    return {
      status: 200,
      body: {
        usable: false,
        code: "unpaired",
        message: `Chrome is not connected to Molt on ${m}.`,
        fix: `In Chrome on ${m}, open the Molt extension, sign in if needed, click Connect, then click Allow in the Molt app.`,
        machine_name: m,
        pending_request: false,
        connected_machines: [],
      },
    };
  }
  return {
    status: 200,
    body: {
      usable: true,
      code: "connected",
      message: `Connected to ${m}. Agents can use this browser.`,
      machine_name: m,
      pending_request: false,
      connected_machines: [],
    },
  };
}

function makeBackendServer() {
  return createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    res.setHeader("content-type", "application/json");
    if (u.pathname === "/api/health") {
      return res.end(JSON.stringify({ status: "ok" }));
    }
    if (u.pathname === "/api/browser/status" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const { status, body: out } = computeAuthenticatedStatus(req, JSON.parse(body || "{}"));
        res.statusCode = status;
        res.end(JSON.stringify(out));
      });
      return;
    }
    if (u.pathname === "/api/browser/grant" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const { session_id, lease } = JSON.parse(body);
        if (lease !== leaseFor(session_id)) {
          res.statusCode = 403;
          return res.end(JSON.stringify({ error: { code: "bad_lease", message: "bad lease" } }));
        }
        const { body: st } = computeAuthenticatedStatus(
          { headers: { "x-molt-browser-client": "1" } },
          { session_id, lease, include_peers: true }
        );
        if (!st.usable) {
          res.statusCode = 403;
          return res.end(JSON.stringify({ error: { code: st.code, message: `${st.message} ${st.fix}`.trim() } }));
        }
        res.end(JSON.stringify({ grant: mint(session_id) }));
      });
      return;
    }
    if (u.pathname === "/auth/redirect") {
      const returnUrl = u.searchParams.get("return_url");
      res.setHeader("content-type", "text/html");
      return res.end(`<script>const r = new URL(${JSON.stringify(returnUrl)}); r.searchParams.set("token", "plat-jwt"); location.href = r.toString();</script>`);
    }
    if (u.pathname === "/api/browser/session" && req.method === "POST") {
      return res.end(JSON.stringify({ token: extToken, expires_at: Math.floor(Date.now() / 1000) + 3600, user: { id: "user-1", email: "lois@molt.test", name: "Lois" } }));
    }
    if (u.pathname === "/api/browser/verify" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const { token } = JSON.parse(body);
        const reqInfo = JSON.parse(Buffer.from(token, "base64url").toString("utf8"));
        res.end(JSON.stringify({
          valid: true,
          user: { id: "user-1", email: "lois@molt.test", name: "Lois" },
          connection: {
            user_id: "user-1",
            machine_id: backendState.machineId,
            machine_name: backendState.machineName,
            request_id: reqInfo.request_id,
            browser_install_id: reqInfo.browser_install_id,
            kid: reqInfo.kid,
            public_key: rawPublic,
          },
        }));
      });
      return;
    }
    res.setHeader("content-type", "text/html");
    res.end("<!doctype html><title>Truth Test</title><h1>One Truth OK</h1>");
  });
}

function launchChrome(profileDir) {
  const proc = spawn(
    chrome,
    [
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-pipe",
      "--enable-unsafe-extension-debugging",
      "--no-first-run",
      "--no-default-browser-check",
      "--use-mock-keychain",
      "--headless=new",
      "about:blank",
    ],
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
  return { proc, cdp };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const expect = (ok, what) => {
  console.log(ok ? `ok   ${what}` : `FAIL ${what}`);
  if (!ok) failures++;
};

let server = makeBackendServer();
await new Promise((r) => server.listen(0, "127.0.0.1", r));
let port = server.address().port;
let base = `http://127.0.0.1:${port}`;
writeFileSync(join(dataDir, "local_backend.json"), JSON.stringify({ port }));

const runCli = (args, extraEnv = {}) =>
  new Promise((resolve) => {
    execFile(
      bin,
      args,
      {
        env: {
          ...env,
          MOLTCODE_SESSION_ID: "sess-truth",
          MOLT_BROWSER_LEASE: leaseFor("sess-truth"),
          MOLT_BROWSER_GRANT_URL: `${base}/api/browser/grant`,
          ...extraEnv,
        },
        encoding: "utf8",
        timeout: 15000,
      },
      (err, stdout, stderr) => resolve({ ok: !err, out: (stdout + stderr).trim() })
    );
  });

let browserA = null;
let browserB = null;

try {
  await runCli(["setup"]);

  // Launch Chrome Profile A and load unpacked extension.
  browserA = launchChrome(profileA);
  const { id: extId } = await browserA.cdp("Extensions.loadUnpacked", { path: join(root, "extension") });

  const swEval = async (b, expression) => {
    for (let attempt = 0; attempt < 20; attempt++) {
      const { targetInfos } = await b.cdp("Target.getTargets");
      const sw = targetInfos.find((t) => t.type === "service_worker" && t.url.includes(extId));
      if (sw) {
        const { sessionId } = await b.cdp("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
        const r = await b.cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
        await b.cdp("Target.detachFromTarget", { sessionId }).catch(() => {});
        return r.result?.value;
      }
      await sleep(250);
    }
    return null;
  };

  const openPopup = async (b) => {
    const { targetId } = await b.cdp("Target.createTarget", { url: `chrome-extension://${extId}/popup.html` });
    const { sessionId } = await b.cdp("Target.attachToTarget", { targetId, flatten: true });
    return {
      targetId,
      eval: async (expr) => (await b.cdp("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }, sessionId)).result?.value,
    };
  };

  const waitFor = async (fn, tries = 30) => {
    for (let i = 0; i < tries; i++) {
      if (await fn()) return true;
      await sleep(250);
    }
    return false;
  };

  await swEval(browserA, `chrome.storage.local.set({ platformUrl: ${JSON.stringify(base)} })`);
  const popupA = await openPopup(browserA);
  await waitFor(() => popupA.eval(`!document.getElementById("sign-in").hidden`));
  await popupA.eval(`document.getElementById("sign-in").click()`);
  expect(await waitFor(() => popupA.eval(`document.getElementById("account-detail").textContent.includes("lois@molt.test")`)), "1a. Profile A signed in");

  // 1. Missing Allow step: click Connect, watch receives request, Allow NOT given yet.
  const watchPromise = runCli(["watch", "--json", "--timeout", "8"]);
  await sleep(300);
  await popupA.eval(`document.getElementById("connect").click()`);
  const watched = JSON.parse((await watchPromise).out || "{}");
  backendState.pendingRequest = watched.request;
  expect(!!backendState.pendingRequest?.request_id, "1b. Molt received connect request");

  const beforeAllowCli = await runCli(["open", base]);
  expect(!beforeAllowCli.ok && beforeAllowCli.out.includes("waiting_for_allow") && beforeAllowCli.out.includes("Click Allow in the Molt app on Mac Main Pro"), "1c. Agent told Allow is missing on Mac Main Pro");
  expect(await waitFor(() => popupA.eval(`document.getElementById("connect-waiting").textContent.includes("Click Allow in the Molt app")`)), "1d. Popup says the same Allow step");

  // Now grant Allow.
  const connectToken = Buffer.from(JSON.stringify({
    request_id: backendState.pendingRequest.request_id,
    browser_install_id: backendState.pendingRequest.browser_install_id,
    kid: "kid-1",
  })).toString("base64url");
  const pairedReq = backendState.pendingRequest;
  backendState.pendingRequest = null;
  const statusToken = `st-${randomUUID()}`;
  backendState.paired = {
    pair_id: pairedReq.request_id,
    kid: "kid-1",
    user_id: "user-1",
    browser_install_id: pairedReq.browser_install_id,
    status_token: statusToken,
  };
  const acceptRes = await runCli(["connect", JSON.stringify({ request_id: pairedReq.request_id, kid: "kid-1", public_key: rawPublic, token: connectToken, status_token: statusToken })]);
  expect(acceptRes.ok, "1e. Allow completed pairing");
  expect(await waitFor(() => popupA.eval(`document.getElementById("step-connect").className === "done" && document.getElementById("connect-detail").textContent.includes("Connected to Mac Main Pro")`)), "1f. Popup shows Connected once usable");

  const openRes = await runCli(["open", base]);
  expect(openRes.ok && openRes.out.includes("Truth Test"), "1g. Agent opens tab successfully");

  // 1h. Web page inside Chrome attempting to probe /api/browser/status NEVER gets an answer
  // (cross-origin page fails CORS preflight -> BLOCKED; even same-origin carries Sec-Fetch-Site/Origin -> 403 {usable:false}).
  const otherPageServer = createServer((_req, res) => {
    res.setHeader("content-type", "text/html");
    res.end("<!doctype html><title>External Site</title><p>external</p>");
  });
  await new Promise((r) => otherPageServer.listen(0, "127.0.0.1", r));
  const otherBase = `http://127.0.0.1:${otherPageServer.address().port}`;
  await runCli(["navigate", otherBase]);
  const webProbeEval = await runCli([
    "eval",
    `fetch(${JSON.stringify(base + "/api/browser/status")}, { method: "POST", headers: { "Content-Type": "application/json", "X-Molt-Browser-Client": "1" }, body: "{}" }).then(async r => "HTTP_" + r.status + ":" + await r.text()).catch(() => "BLOCKED")`,
  ]);
  otherPageServer.close();
  expect(webProbeEval.ok && webProbeEval.out.includes("BLOCKED"), "1h. Cross-origin web page fetch to /api/browser/status is blocked");

  // 1i. Unauthenticated local non-browser process probing /api/browser/status gets nothing useful.
  const unauthRes = await new Promise((resolveReq, rejectReq) => {
    const req = httpRequest(
      `${base}/api/browser/status`,
      { method: "POST", headers: { "Content-Type": "application/json", "X-Molt-Browser-Client": "1" } },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => resolveReq({ status: res.statusCode, json: JSON.parse(data) }));
      }
    );
    req.on("error", rejectReq);
    req.end(JSON.stringify({ include_peers: true }));
  });
  expect(unauthRes.status === 401 && Object.keys(unauthRes.json).join(",") === "usable" && unauthRes.json.usable === false, "1i. Unauthenticated local caller gets only 401 {usable:false}");

  // 2a. Molt backend stops: popup drops Connected immediately; Molt restarts on a NEW port: auto-recovers!
  const oldGrantUrl = `${base}/api/browser/grant`;
  await new Promise((r) => server.close(r));
  expect(await waitFor(() => popupA.eval(`document.getElementById("step-connect").className !== "done" && document.getElementById("connect-detail").textContent.includes("Molt app is not running")`), 35), "2a. Popup drops Connected when Molt backend stops");

  server = makeBackendServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
  base = `http://127.0.0.1:${port}`;
  writeFileSync(join(dataDir, "local_backend.json"), JSON.stringify({ port }));
  await swEval(browserA, `chrome.storage.local.set({ platformUrl: ${JSON.stringify(base)} })`);

  expect(await waitFor(() => popupA.eval(`document.getElementById("step-connect").className === "done"`), 35), "2b. Popup reconnects automatically after Molt restart on new port");
  const portRecovered = await runCli(["tabs"], { MOLT_BROWSER_GRANT_URL: oldGrantUrl });
  expect(portRecovered.ok, "2c. Agent session with pre-restart MOLT_BROWSER_GRANT_URL recovers new port from local_backend.json");

  // 2d. Stale pairing mismatch (tonight's exact Mac Main Pro bug: Molt lost pairing while Chrome kept it).
  const savedPairing = backendState.paired;
  backendState.paired = null;
  expect(await waitFor(() => popupA.eval(`document.getElementById("step-connect").className !== "done" && !document.getElementById("connect").hidden && document.getElementById("connect-detail").textContent.includes("older connection")`), 35), "2d. Popup drops Connected on stale pairing and offers Connect directly");
  const mismatchStatus = await runCli(["status"]);
  expect(mismatchStatus.out.includes("pair_mismatch") && mismatchStatus.out.includes("older connection"), "2e. molt-browser status reports the exact same pair_mismatch reason");
  backendState.paired = savedPairing;
  expect(await waitFor(() => popupA.eval(`document.getElementById("step-connect").className === "done"`), 35), "2f. Restoring matching pairing returns popup to Connected");

  // 3. Second Chrome profile (unpaired) opens alongside paired Profile A, then closes.
  browserB = launchChrome(profileB);
  await browserB.cdp("Extensions.loadUnpacked", { path: join(root, "extension") });
  const popupB = await openPopup(browserB);
  expect(await waitFor(() => popupB.eval(`document.getElementById("connect-detail").textContent.includes("Another Chrome profile is connected")`), 35), "3a. Second unpaired Chrome profile yields bridge.sock and explains why");
  const duringProfileB = await runCli(["tabs"]);
  expect(duringProfileB.ok, "3b. Paired Profile A stays usable while second Chrome profile is open");
  browserB.proc.kill("SIGTERM");
  browserB = null;
  await sleep(600);
  const afterProfileBClosed = await runCli(["tabs"]);
  expect(afterProfileBClosed.ok, "3c. Paired Profile A stays usable after second Chrome profile closes");

  // 4. Sleep/wake socket unlink self-healing: delete bridge.sock on disk while host lives.
  unlinkSync(join(stateDir, "bridge.sock"));
  expect(await waitFor(async () => (await runCli(["tabs"])).ok, 25), "4. Host self-heals missing bridge.sock within 2s after sleep/unlink");

  // 5. Chrome restart: quit Profile A completely, test "agent on another computer" while closed, then relaunch Profile A!
  browserA.proc.kill("SIGTERM");
  await new Promise((r) => browserA.proc.once("exit", r));
  browserA = null;

  // Simulate agent running on junaid-bz while Mac Main Pro has Chrome connected.
  backendState.paired = null;
  backendState.machineName = "junaid-bz";
  backendState.connectedPeers = ["Mac Main Pro"];
  const otherMachineRes = await runCli(["open", base]);
  expect(!otherMachineRes.ok && otherMachineRes.out.includes("not_connected_here") && otherMachineRes.out.includes("Chrome is connected on Mac Main Pro"), "5a. Agent on another computer is told Chrome is connected on Mac Main Pro");

  // Restore Mac Main Pro pairing and relaunch Chrome Profile A: auto-reconnects without re-pairing!
  backendState.machineName = "Mac Main Pro";
  backendState.connectedPeers = [];
  backendState.paired = savedPairing;
  browserA = launchChrome(profileA);
  await browserA.cdp("Extensions.loadUnpacked", { path: join(root, "extension") });
  expect(await waitFor(async () => (await runCli(["open", base])).ok, 30), "5b. Chrome restart reconnects automatically without re-pairing");
} finally {
  browserA?.proc.kill("SIGTERM");
  browserB?.proc.kill("SIGTERM");
  server.close();
  rmSync(tmp, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
console.log("\nAll One-Truth real-Chrome checks passed.");
