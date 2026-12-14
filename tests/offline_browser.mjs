// Run with Node 22+ and an installed Chromium, Chrome or Edge.
import assert from "node:assert/strict";
import { createPublicKey, verify as verifySignature } from "node:crypto";
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const executable = process.argv[2];
if (!executable) throw Error("Usage: node tests/offline_browser.mjs <browser-executable>");
const source = fileURLToPath(new URL("../verify.html", import.meta.url));
const pageURL = pathToFileURL(source).href;
const tempRoot = resolve(tmpdir());
const directory = await mkdtemp(join(tempRoot, "craton-verifier-browser-"));
const profile = join(directory, "profile");

async function until(check, message, limit = 15000) {
  const deadline = Date.now() + limit;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await delay(100);
  }
  throw Error(message);
}

function connect(url, observe) {
  const socket = new WebSocket(url);
  const pending = new Map();
  let nextId = 0;
  socket.addEventListener("message", event => {
    const data = JSON.parse(event.data);
    if (data.method) return observe(data);
    const request = pending.get(data.id);
    if (!request) return;
    pending.delete(data.id);
    clearTimeout(request.timer);
    if (data.error) request.reject(Error(data.error.message));
    else request.resolve(data.result);
  });
  socket.addEventListener("close", () => {
    for (const request of pending.values()) {
      clearTimeout(request.timer);
      request.reject(Error("Browser connection closed"));
    }
    pending.clear();
  });
  return {
    socket,
    async ready() {
      await until(() => {
        if (socket.readyState > WebSocket.OPEN) throw Error("Browser connection failed");
        return socket.readyState === WebSocket.OPEN;
      }, "Timed out connecting to browser", 5000);
    },
    send(method, params = {}) {
      const id = ++nextId;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(Error("Timed out waiting for " + method));
        }, 15000);
        pending.set(id, { resolve, reject, timer });
        socket.send(JSON.stringify({ id, method, params }));
      });
    }
  };
}

// Runs in the shipped document, with no source rewriting or virtual clock.
async function exercisePage() {
  const get = id => document.getElementById(id);
  const result = get("result");
  function verify() {
    return new Promise(resolve => {
      const observer = new MutationObserver(() => {
        if (result.textContent.trim().startsWith("{")) {
          observer.disconnect();
          resolve(JSON.parse(result.textContent));
        }
      });
      observer.observe(result, { subtree: true, childList: true, characterData: true });
      get("verifyButton").click();
    });
  }
  get("clearButton").click();
  get("sampleButton").click();
  const sample = await verify();
  const keys = JSON.parse(get("jwksInput").value);
  const key = keys.keys[0];
  const uses = {
    verification: { keys: [{ ...key, use: "sig", key_ops: ["verify"], alg: "EdDSA" }] },
    missing: { keys: [] },
    ambiguous: { keys: [key, { ...key }] },
    encryption: { keys: [{ ...key, use: "enc" }] },
    signingOnly: { keys: [{ ...key, key_ops: ["sign"] }] },
    otherAlgorithm: { keys: [{ ...key, alg: "ES256" }] },
  };
  const reports = {};
  for (const [name, jwks] of Object.entries(uses)) {
    get("jwksInput").value = JSON.stringify(jwks);
    reports[name] = await verify();
  }
  return { sample, reports, inputs: uses, receipt: JSON.parse(get("receiptInput").value) };
}

const browser = spawn(executable, [
  "--headless=new", "--disable-gpu", "--disable-extensions", "--disable-sync",
  "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
  "--disable-component-update", "--host-resolver-rules=MAP * ~NOTFOUND",
  "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
  "--user-data-dir=" + profile, "about:blank",
], { stdio: "ignore", windowsHide: true, detached: process.platform !== "win32" });
let launchError;
browser.on("error", error => { launchError = error; });
const closed = once(browser, "close").catch(() => []);
let cdp;
try {
  const port = await until(async () => {
    if (launchError) throw launchError;
    if (browser.exitCode !== null) throw Error("Browser exited during startup");
    try {
      return Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]);
    } catch (error) {
      if (!["ENOENT", "EBUSY"].includes(error.code)) throw error;
    }
  }, "Browser did not publish a loopback debugging port", 45000);
  const origin = "http://127.0.0.1:" + port;
  const response = await fetch(origin + "/json/list", { signal: AbortSignal.timeout(5000) });
  assert.equal(response.status, 200);
  const target = (await response.json()).find(item => item.type === "page" && item.url === "about:blank");
  assert.ok(target, "Expected a fresh browser tab");
  const endpoint = new URL(target.webSocketDebuggerUrl);
  assert.equal(endpoint.host, "127.0.0.1:" + port);
  const networkAttempts = [];
  cdp = connect(endpoint.href, event => {
    if (event.method === "Network.requestWillBeSent" || event.method === "Network.webSocketCreated") {
      const url = event.params.request?.url ?? event.params.url;
      if (/^(https?|wss?):/i.test(url)) networkAttempts.push(new URL(url).protocol);
    }
  });
  await cdp.ready();
  await cdp.send("Network.enable");
  await cdp.send("Network.setBlockedURLs", { urls: ["http://*", "https://*", "ws://*", "wss://*"] });
  await cdp.send("Page.enable");
  const nav = await cdp.send("Page.navigate", { url: pageURL });
  assert.ok(!nav.errorText, nav.errorText);
  const evaluate = async expression => {
    const { result, exceptionDetails } = await cdp.send("Runtime.evaluate", {
      expression, returnByValue: true, awaitPromise: true,
    });
    if (exceptionDetails) throw Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  await until(() => evaluate("document.readyState === 'complete' && !!document.getElementById('verifyButton')"),
              "Offline page did not finish loading");
  // Compare the shipped HTML primitive and Node's OpenSSL with RFC 8032 section 7.1.
  const vectors = JSON.parse(await readFile(new URL("./fixtures/rfc8032-ed25519.json", import.meta.url), "utf8"));
  for (const vector of vectors) {
    const rawKey = Buffer.from(vector.publicKey, "hex");
    const signature = Buffer.from(vector.signature, "hex");
    const message = Buffer.from(vector.message, "hex");
    const key = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), rawKey]),
      format: "der", type: "spki" });
    for (const [input, expected] of [[message, true], [Buffer.concat([message, Buffer.of(0)]), false]]) {
      assert.equal(verifySignature(null, input, key, signature), expected, "OpenSSL vector " + vector.id);
      const args = [signature, input, rawKey].map(bytes => "Uint8Array.from(" + JSON.stringify([...bytes]) + ")");
      assert.equal(await evaluate("verifyEd25519(" + args.join(",") + ")"), expected, "HTML vector " + vector.id);
    }
  }
  console.log("RFC 8032 Ed25519 vectors 1-3 and modified messages passed in HTML and OpenSSL " + process.versions.openssl);
  const { sample, reports, inputs, receipt } = await evaluate("(" + exercisePage.toString() + ")()");
  assert.equal(sample.verified, false);
  assert.equal(sample.signature_valid, true);
  assert.equal(sample.issuer_identity_verified, false);
  assert.equal(sample.verification_scope, "signature_matches_supplied_key");
  assert.equal(reports.verification.signature_valid, true);
  assert.equal(reports.verification.issuer_identity_verified, false);
  for (const name of ["missing", "ambiguous", "encryption", "signingOnly", "otherAlgorithm"]) {
    assert.equal(reports[name].verified, false, name);
    assert.equal(reports[name].signature_valid, false, name);
    assert.equal(reports[name].issuer_identity_verified, false, name);
  }
  const receiptFile = join(directory, "test-receipt.json");
  const keyFile = join(directory, "test-jwks.json");
  const cli = fileURLToPath(new URL("../verify.py", import.meta.url));
  const python = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  await writeFile(receiptFile, JSON.stringify(receipt));
  for (const [name, keys] of Object.entries(inputs)) {
    await writeFile(keyFile, JSON.stringify(keys));
    const run = spawnSync(python, ["-I", "-B", cli, receiptFile, "--jwks", keyFile], {
      encoding: "utf8", windowsHide: true, timeout: 15000,
    });
    if (run.error) throw run.error;
    assert.equal(run.status, name === "verification" ? 2 : 1, name);
    const result = JSON.parse(run.stdout);
    for (const field of ["signature_valid", "issuer_identity_verified", "verified"]) {
      assert.equal(result[field], reports[name][field], name + " " + field);
    }
  }
  assert.deepEqual(networkAttempts, []);
  console.log(JSON.stringify({ signature_valid: true, issuer_identity_verified: false,
    verified: false, shared_key_policy_inputs: 6, app_network_attempts: 0 }));
} finally {
  if (cdp?.socket.readyState === WebSocket.OPEN) {
    await cdp.send("Browser.close").catch(() => {});
    cdp.socket.close();
  } else {
    cdp?.socket.close();
  }
  const waitForClose = ms => Promise.race([closed.then(() => true), delay(ms, false, { ref: false })]);
  if (!await waitForClose(5000) && browser.pid && browser.exitCode === null && browser.signalCode === null) {
    try {
      if (process.platform === "win32") {
        execFileSync("taskkill", ["/PID", String(browser.pid), "/T", "/F"], {
          stdio: "ignore", windowsHide: true, timeout: 5000,
        });
      } else {
        process.kill(-browser.pid, "SIGKILL");
      }
    } catch (error) {
      // Chromium may finish its graceful shutdown while the fallback is starting.
      if (!await waitForClose(5000)) throw error;
    }
  }
  assert.ok(await waitForClose(5000), "Browser cleanup failed");
  assert.equal(dirname(directory), tempRoot);
  await rm(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
}
