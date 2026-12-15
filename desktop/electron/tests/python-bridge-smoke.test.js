"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { PythonIpcBridge, resolvePythonExecutable } = require("../main/python-bridge");
const { createChatStore } = require("../renderer/chat-store");
const { formatBenchmarkCsv } = require("../renderer/lab-tools");

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");

function waitForEvent(eventList, predicate, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const existing = eventList.find(predicate);
    if (existing) {
      resolve(existing);
      return;
    }
    const deadline = Date.now() + timeoutMs;
    const interval = setInterval(() => {
      const found = eventList.find(predicate);
      if (found) {
        clearInterval(interval);
        resolve(found);
        return;
      }
      if (Date.now() >= deadline) {
        clearInterval(interval);
        reject(
          new Error(
            `Timed out waiting for IPC event. Seen events: ${JSON.stringify(
              eventList.map((e) => ({ event: e.event, payload: e.payload }))
            )}`
          )
        );
      }
    }, 20);
  });
}

function startLiveRelayServer(pythonExe, receivedDir, algorithm = "ml-kem-768") {
  const inlineServerScript = [
    "import json, sys",
    "sys.path.insert(0, 'src')",
    "from server.relay import RelayServer",
    `srv = RelayServer('127.0.0.1', 0, 5*1024*1024, 4096, r'''${receivedDir}''', mode='secure', key_exchange='${algorithm}')`,
    "srv.start()",
    "print(json.dumps({'port': srv.port, 'fingerprint': srv.identity_fingerprint()}), flush=True)",
    "sys.stdin.readline()",
    "srv.stop()",
  ].join("; ");

  return new Promise((resolve, reject) => {
    const proc = spawn(pythonExe, ["-c", inlineServerScript], {
      cwd: REPO_ROOT,
      shell: false,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        PYTHONUNBUFFERED: "1",
        PYTHONUTF8: "1",
      },
    });

    let stdoutBuf = "";
    let stderrBuf = "";
    let resolved = false;

    proc.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf8");
      const lines = stdoutBuf.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}") && !resolved) {
          try {
            const info = JSON.parse(trimmed);
            if (info.port && info.fingerprint) {
              resolved = true;
              resolve({
                port: info.port,
                fingerprint: info.fingerprint,
                stop: () =>
                  new Promise((done) => {
                    proc.once("close", () => done());
                    try {
                      proc.stdin.write("stop\n");
                      proc.stdin.end();
                    } catch (_e) {
                      proc.kill();
                    }
                  }),
              });
            }
          } catch (_err) {
            // Wait for complete JSON line
          }
        }
      }
    });

    proc.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf8");
    });

    proc.on("error", (err) => {
      if (!resolved) {
        reject(err);
      }
    });

    proc.on("close", (code) => {
      if (!resolved) {
        reject(new Error(`RelayServer exited early (code=${code}): ${stderrBuf}`));
      }
    });
  });
}

test("End-to-end live smoke test: Electron PythonIpcBridge <-> client_bridge.py <-> RelayServer (ML-KEM-768 + AES-128-GCM)", async () => {
  const pythonExe = resolvePythonExecutable(REPO_ROOT);
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "cryptology-electron-smoke-"));
  const serverReceivedDir = path.join(tmpRoot, "server-received");
  const downloadsRoot = path.join(tmpRoot, "downloads");

  let relayHandle = null;
  let bridgeA = null;
  let bridgeB = null;

  try {
    relayHandle = await startLiveRelayServer(pythonExe, serverReceivedDir, "ml-kem-768");

    const eventsA = [];
    const eventsB = [];
    const storeA = createChatStore({
      host: "127.0.0.1",
      port: relayHandle.port,
      client_id: "client-a",
      mode: "secure",
      algorithm: "ml-kem-768",
    });
    const storeB = createChatStore({
      host: "127.0.0.1",
      port: relayHandle.port,
      client_id: "client-b",
      mode: "secure",
      algorithm: "ml-kem-768",
    });

    bridgeA = new PythonIpcBridge({
      repoRoot: REPO_ROOT,
      pythonExecutable: pythonExe,
      downloadsRoot,
      onEvent: (ev) => {
        eventsA.push(ev);
        storeA.applyIpcEvent(ev);
      },
      onStderr: () => {},
    });

    bridgeB = new PythonIpcBridge({
      repoRoot: REPO_ROOT,
      pythonExecutable: pythonExe,
      downloadsRoot,
      onEvent: (ev) => {
        eventsB.push(ev);
        storeB.applyIpcEvent(ev);
      },
      onStderr: () => {},
    });

    // 1. Connect both Client B and Client A with strict Ed25519 server fingerprint pinning
    bridgeB.handleCommand({
      id: "conn-b",
      command: "connect",
      payload: {
        host: "127.0.0.1",
        port: relayHandle.port,
        client_id: "client-b",
        mode: "secure",
        algorithm: "ml-kem-768",
        pinned_fingerprint: relayHandle.fingerprint,
      },
    });
    bridgeA.handleCommand({
      id: "conn-a",
      command: "connect",
      payload: {
        host: "127.0.0.1",
        port: relayHandle.port,
        client_id: "client-a",
        mode: "secure",
        algorithm: "ml-kem-768",
        pinned_fingerprint: relayHandle.fingerprint,
      },
    });

    const connectedB = await waitForEvent(eventsB, (e) => e.event === "connected");
    const connectedA = await waitForEvent(eventsA, (e) => e.event === "connected");
    await waitForEvent(eventsB, (e) => e.event === "status" && e.payload.connected === true);
    await waitForEvent(eventsA, (e) => e.event === "status" && e.payload.connected === true);

    assert.equal(connectedA.payload.algorithm, "ml-kem-768");
    assert.equal(connectedA.payload.server_fingerprint, relayHandle.fingerprint);
    assert.ok(connectedA.payload.metrics.network_bytes > 0);
    assert.equal(connectedB.payload.client_id, "client-b");
    assert.equal(storeA.getState().connection.online, true);

    // 2. Send encrypted UTF-8 Turkish text message from Client A -> Server -> Client B
    const turkishMessage =
      "Merhaba Client B! Gerçek ML-KEM-768 ve AES-128-GCM köprü testi başarılı (ğüşıöçĞÜŞİÖÇ).";
    storeA.recordOutgoingMessage(null, turkishMessage, true, "msg-cmd-1");
    bridgeA.handleCommand({
      id: "msg-cmd-1",
      command: "send_message",
      payload: { text: turkishMessage },
    });

    const receivedOnB = await waitForEvent(
      eventsB,
      (e) => e.event === "message_received" && e.payload.sender_id === "client-a"
    );
    assert.equal(receivedOnB.payload.text, turkishMessage);
    assert.equal(receivedOnB.payload.encrypted, true);

    const deliveredAckOnA = await waitForEvent(
      eventsA,
      (e) => e.event === "ack" && e.payload.ack_stage === "receiver_delivered"
    );
    assert.equal(deliveredAckOnA.payload.receiver_id, "client-b");
    const outgoingBubble = storeA
      .getState()
      .conversations.peer.messages.find((m) => m.commandId === "msg-cmd-1");
    assert.equal(outgoingBubble.deliveryStage, "receiver_delivered");

    // 3. Send multi-chunk PDF file from Client A -> Server -> Client B & verify SHA-256
    const pdfPath = path.join(tmpRoot, "canli_kopru_deneyi.pdf");
    const pdfContent = Buffer.concat([
      Buffer.from("%PDF-1.4\n", "ascii"),
      Buffer.from(
        "Live Electron-Python IPC Multi-Chunk Encrypted PDF Block\n".repeat(240),
        "ascii"
      ),
      Buffer.from("%%EOF\n", "ascii"),
    ]);
    const expectedSha256 = crypto.createHash("sha256").update(pdfContent).digest("hex");
    fs.writeFileSync(pdfPath, pdfContent);

    storeA.recordOutgoingFile(null, "canli_kopru_deneyi.pdf", true, "pdf-cmd-1");
    bridgeA.handleCommand({
      id: "pdf-cmd-1",
      command: "send_file",
      payload: { path: pdfPath },
    });

    const fileReceivedOnB = await waitForEvent(
      eventsB,
      (e) => e.event === "file_received" && e.payload.file_name === "canli_kopru_deneyi.pdf"
    );
    assert.equal(fileReceivedOnB.payload.encrypted, true);
    assert.equal(fileReceivedOnB.payload.sha256, expectedSha256);
    assert.equal(fileReceivedOnB.payload.file_size, pdfContent.length);

    const reconstructedBytes = fs.readFileSync(fileReceivedOnB.payload.saved_path);
    assert.equal(Buffer.compare(reconstructedBytes, pdfContent), 0);

    // 4. Verify live manual AES-128 vs library AES-128 comparison over IPC
    bridgeA.handleCommand({
      id: "aes-cmd-1",
      command: "run_aes_test",
      payload: {
        plaintext_hex: "00112233445566778899aabbccddeeff",
        key_hex: "000102030405060708090a0b0c0d0e0f",
      },
    });
    const aesResult = await waitForEvent(eventsA, (e) => e.event === "aes_test_result");
    assert.equal(aesResult.payload.match, true);
    assert.equal(aesResult.payload.manual_hex, "69c4e0d86a7b0430d8cdb78070b4c55a");
    assert.equal(aesResult.payload.library_hex, "69c4e0d86a7b0430d8cdb78070b4c55a");

    // 5. Disconnect cleanly
    bridgeA.handleCommand({ id: "disc-a", command: "disconnect" });
    bridgeB.handleCommand({ id: "disc-b", command: "disconnect" });
    await waitForEvent(
      eventsA,
      (e) => e.event === "status" && e.command_id === "disc-a" && e.payload.connected === false
    );
  } finally {
    if (bridgeA) {
      bridgeA.dispose();
    }
    if (bridgeB) {
      bridgeB.dispose();
    }
    if (relayHandle) {
      await relayHandle.stop();
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("End-to-end live Python benchmark smoke test across all 4 key exchange algorithms", async () => {
  const pythonExe = resolvePythonExecutable(REPO_ROOT);
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "cryptology-electron-bench-"));
  const benchResultsDir = path.join(tmpRoot, "results");
  const events = [];
  const store = createChatStore();
  let bridge = null;

  try {
    bridge = new PythonIpcBridge({
      repoRoot: REPO_ROOT,
      pythonExecutable: pythonExe,
      downloadsRoot: path.join(tmpRoot, "downloads"),
      onEvent: (ev) => {
        events.push(ev);
        store.applyIpcEvent(ev);
      },
      onStderr: () => {},
    });

    bridge.handleCommand({
      id: "bench-live-1",
      command: "run_benchmark",
      payload: {
        algorithms: ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"],
        iterations: 1,
        results_dir: benchResultsDir,
      },
    });

    const benchEvent = await waitForEvent(
      events,
      (e) => e.event === "benchmark_result" && e.command_id === "bench-live-1",
      25000
    );

    assert.equal(benchEvent.payload.results.length, 4);
    assert.equal(fs.existsSync(benchEvent.payload.summary_csv_path), true);
    assert.equal(fs.existsSync(benchEvent.payload.summary_json_path), true);

    const storeBench = store.getState().benchmark.lastResult;
    assert.ok(storeBench);
    const csv = formatBenchmarkCsv(storeBench);
    const csvLines = csv.trim().split("\n");
    assert.equal(csvLines.length, 5);
    for (const alg of ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"]) {
      assert.ok(csv.includes(alg), `Expected CSV output to include ${alg}`);
    }
  } finally {
    if (bridge) {
      bridge.dispose();
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
