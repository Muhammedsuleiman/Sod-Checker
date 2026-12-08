import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const origin = `http://127.0.0.1:${Number(process.env.SOD_DASHBOARD_PORT || 8000)}`;
const dashboard = `${origin}/dashboard`;
const fixture = (name) => fileURLToPath(new URL(`../examples/${name}.csv`, import.meta.url));

async function until(check, message, timeout = 6000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = await check();
    if (result) return result;
    await delay(50);
  }
  assert.fail(message);
}

async function connect(socketUrl) {
  const socket = new WebSocket(socketUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });
  let id = 0;
  const pending = new Map();
  const events = new EventTarget();
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.method) events.dispatchEvent(new CustomEvent(message.method, { detail: message.params }));
    if (!pending.has(message.id)) return;
    const { resolve, reject } = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) reject(new Error(message.error.message));
    else resolve(message.result);
  });
  socket.addEventListener("close", () => {
    for (const { reject } of pending.values()) reject(new Error("Browser connection closed."));
  });
  return {
    send(method, params = {}) {
      return new Promise((resolve, reject) => {
        pending.set(++id, { resolve, reject });
        socket.send(JSON.stringify({ id, method, params }));
      });
    },
    events,
    close: () => socket.close(),
  };
}

test("dashboard sample, uploads, errors, and responsive layout in Chromium", { timeout: 45000 }, async () => {
  const defaultPaths = [
    join(process.env.ProgramFiles || "", "Google/Chrome/Application/chrome.exe"),
    join(process.env["ProgramFiles(x86)"] || "", "Microsoft/Edge/Application/msedge.exe"),
  ];
  const executable = process.env.SOD_BROWSER_PATH || defaultPaths.find(existsSync);
  assert.ok(executable, "Install Chrome or Edge, or point SOD_BROWSER_PATH to a Chromium executable.");
  assert.ok((await fetch(`${origin}/health`)).ok, "Start Uvicorn before running the browser test.");

  const tempRoot = await realpath(tmpdir());
  const profile = await mkdtemp(join(tempRoot, "sod-browser-"));
  const browser = spawn(executable, [
    "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run",
    "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
    "--disable-extensions", "--disable-gpu", "about:blank",
  ], { windowsHide: true, stdio: "ignore" });
  const exited = new Promise((resolve) => {
    browser.once("exit", resolve);
    browser.once("error", resolve);
  });
  let protocol;
  try {
    const port = await until(async () => {
      const file = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(() => "");
      return file.split("\n")[0];
    }, "Could not start the Chromium debugging port.", 12000);
    const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    protocol = await connect(pages.find((page) => page.type === "page").webSocketDebuggerUrl);
    const { send, events } = protocol;
    const requested = [];
    let sampleResponseId;
    events.addEventListener("Network.requestWillBeSent", ({ detail }) => {
      requested.push(detail.request.url);
    });
    events.addEventListener("Network.responseReceived", ({ detail }) => {
      if (!sampleResponseId && detail.response.url === `${origin}/audit?include_notes=false`) {
        sampleResponseId = detail.requestId;
      }
    });
    await send("Network.enable");
    await send("Page.enable");
    await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 850, deviceScaleFactor: 1, mobile: false });
    await send("Page.navigate", { url: dashboard });

    async function evaluate(expression) {
      const response = await send("Runtime.evaluate", { expression, returnByValue: true });
      assert.ok(!response.exceptionDetails, response.exceptionDetails?.exception?.description);
      return response.result.value;
    }
    const click = (id) => evaluate(`document.getElementById(${JSON.stringify(id)}).click()`);
    const text = (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).textContent`);
    const visible = (id) => evaluate(`!document.getElementById(${JSON.stringify(id)}).hidden`);
    const disabled = (id) => evaluate(`document.getElementById(${JSON.stringify(id)}).disabled`);
    const waitForResult = () => until(() => visible("results"), "Results did not appear.");
    const waitForError = () => until(() => visible("audit-error"), "An error message did not appear.");

    await until(() => evaluate('document.readyState === "complete" && !!document.getElementById("run-sample")'),
      "Dashboard did not load.");
    assert.equal(await disabled("run-audit"), true);
    assert.equal(await evaluate('document.getElementById("include-notes").checked'), false);
    assert.equal(await evaluate(
      'document.querySelector(".setup").getBoundingClientRect().right < document.querySelector(".results-pane").getBoundingClientRect().left'
    ), true, "Desktop layout should have separate columns.");

    // Sample must ignore a checked manual notes switch, even on a configured server.
    await click("include-notes");
    await click("run-sample");
    await waitForResult();
    assert.equal(await text("#result-source"), "Synthetic sample data");
    assert.deepEqual(await evaluate('Array.from(document.querySelectorAll("#summary dd"), (n) => n.textContent)'),
      ["3", "4", "2", "1", "1"]);
    assert.equal(await evaluate('document.querySelectorAll("#findings .finding").length'), 1);
    const finding = await text("#findings");
    for (const evidence of [
      "U001", "SOD-PAY-001", "Create and approve payments", "high severity",
      "payments.create", "PAYMENT_CLERK", "payments.approve", "PAYMENT_APPROVER",
    ]) assert.ok(finding.includes(evidence), `Missing evidence: ${evidence}`);
    assert.ok(!finding.includes("U002"));
    assert.match(await text("#unmapped"), /U003.*UNKNOWN_ROLE/s);
    assert.equal(await text("#completeness"), "Audit incomplete: some role assignments could not be checked");
    assert.ok(requested.includes(`${origin}/audit?include_notes=false`));
    assert.ok(requested.every((url) => new URL(url).origin === origin), "Only same-origin requests should load.");
    const sampleResponse = JSON.parse((await send("Network.getResponseBody", { requestId: sampleResponseId })).body);
    await click("include-notes");

    async function selectFixture(selector, name) {
      const { root } = await send("DOM.getDocument");
      const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector });
      await send("DOM.setFileInputFiles", { nodeId, files: [fixture(name)] });
    }

    await selectFixture("#user-roles", "user_roles");
    assert.equal(await disabled("run-audit"), true);
    await selectFixture("#role-permissions", "role_permissions");
    assert.equal(await disabled("run-audit"), false);
    await click("run-audit");
    await waitForResult();
    assert.equal(await text("#result-source"), "Uploaded CSVs");
    assert.equal(await text("#findings"), finding);

    async function setAssignments(csvExpression) {
      await evaluate(`(() => {
        const input = document.getElementById("user-roles");
        const transfer = new DataTransfer();
        transfer.items.add(new File([${csvExpression}], "browser-test.csv", {type:"text/csv"}));
        input.files = transfer.files;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      })()`);
      await click("run-audit");
    }
    await setAssignments(JSON.stringify("wrong,header\nU001,PAYMENT_CLERK\n"));
    await waitForError();
    assert.match(await text("#audit-error"), /User-to-role assignments: row 1/);
    assert.equal(await visible("results"), false, "The previous audit must be hidden.");

    await setAssignments('"x".repeat(1048577)');
    await waitForError();
    assert.match(await text("#audit-error"), /Upload too large/);

    const markup = "<img src=x>";
    await setAssignments(JSON.stringify(`user_id,role_id\n${markup},UNKNOWN_ROLE\n`));
    await waitForResult();
    assert.equal(await text("#completeness"), "Audit incomplete: some role assignments could not be checked");
    assert.match(await text("#findings"), /No findings were confirmed/);
    assert.ok((await text("#unmapped")).includes(markup));
    assert.equal(await evaluate('document.querySelector("#unmapped img") === null'), true);

    for (const width of [390, 320]) {
      await send("Emulation.setDeviceMetricsOverride", { width, height: 850, deviceScaleFactor: 1, mobile: true });
      assert.equal(await evaluate(
        'document.querySelector(".setup").getBoundingClientRect().bottom < document.querySelector(".results-pane").getBoundingClientRect().top'
      ), true, "Phone layout should stack inputs above results.");
      assert.equal(await evaluate(`document.documentElement.scrollWidth <= ${width}`), true);
    }

    await setAssignments(JSON.stringify("user_id,role_id\nU002,PAYMENT_CLERK\n"));
    await waitForResult();
    assert.match(await text("#completeness"), /^Audit complete/);
    assert.match(await text("#findings"), /No conflicts were found/);

    await send("Fetch.enable", { patterns: [{ urlPattern: `${origin}/audit?*` }] });
    async function interceptedAudit() {
      const paused = new Promise((resolve) => {
        events.addEventListener("Fetch.requestPaused", ({ detail }) => resolve(detail), { once: true });
      });
      await click("run-audit");
      return paused;
    }
    const { requestId } = await interceptedAudit();
    assert.equal(await disabled("run-audit"), true);
    assert.equal(await visible("results"), false);
    assert.match(await text("#empty-title"), /Running audit/);
    await send("Fetch.fulfillRequest", { requestId, responseCode: 503 });
    await waitForError();
    assert.match(await text("#audit-error"), /audit server could not complete this request/);
    assert.equal(await disabled("run-audit"), false);

    // Intercept the optional request so the test never contacts Gemini.
    await selectFixture("#user-roles", "user_roles");
    await click("include-notes");
    async function mockNotes(notes) {
      const paused = await interceptedAudit();
      assert.equal(paused.request.url, `${origin}/audit?include_notes=true`);
      await send("Fetch.fulfillRequest", {
        requestId: paused.requestId,
        responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        body: Buffer.from(JSON.stringify({ ...sampleResponse, notes })).toString("base64"),
      });
      await waitForResult();
    }

    const noteText = "<b>Confirm business need with the access owner.</b>";
    await mockNotes({
      status: "available",
      by_rule: [{ rule_id: "SOD-PAY-001", status: "available", text: noteText }],
    });
    assert.equal(await text(".advisory p"), noteText);
    assert.equal(await evaluate('document.querySelector(".advisory b") === null'), true);

    await mockNotes({ status: "unavailable", by_rule: [] });
    assert.match(await text("#notes-status"), /AI notes could not be generated/);
    assert.equal(await text("#findings"), finding);
  } finally {
    protocol?.close();
    browser.kill();
    await exited;
    // Remove only the isolated browser profile created by this test.
    if (dirname(profile) === tempRoot && basename(profile).startsWith("sod-browser-")) {
      await rm(profile, { recursive: true, force: true, maxRetries: 4 });
    }
  }
});
