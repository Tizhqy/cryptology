"use strict";

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const test = require("node:test");

const { MockIpcBridge } = require("../main/mock-bridge");
const {
  PythonIpcBridge,
  resolvePackagedBridgeExecutable,
} = require("../main/python-bridge");
const { createChatStore } = require("../renderer/chat-store");
const {
  AVAILABLE_THEMES,
  SHORTCUT_DEFINITIONS,
  THEME_LABELS,
  formatBenchmarkCsv,
  formatInspectorLogExport,
  normalizeBenchmarkRows,
  normalizeTheme,
  resolveNextTheme,
  resolveShortcutAction,
  validateHexBlock16,
} = require("../renderer/lab-tools");

function createFakeChildProcess() {
  const child = new EventEmitter();
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.exitCode = null;
  child.killed = false;
  child.kill = () => {
    child.killed = true;
    child.exitCode = 0;
    child.emit("close", 0, "SIGTERM");
  };
  return child;
}

test("resolveShortcutAction maps all 8 Week 2 shortcuts and Escape with code fallback", () => {
  assert.equal(SHORTCUT_DEFINITIONS.length, 8);

  assert.equal(
    resolveShortcutAction({ key: ",", code: "Comma", ctrlKey: true, shiftKey: false }),
    "open_settings"
  );
  assert.equal(
    resolveShortcutAction({ key: "b", code: "KeyB", ctrlKey: true, shiftKey: true }),
    "open_benchmark"
  );
  assert.equal(
    resolveShortcutAction({ key: "I", code: "KeyI", ctrlKey: true, shiftKey: true }),
    "open_inspector"
  );
  assert.equal(
    resolveShortcutAction({ key: "a", code: "KeyA", metaKey: true, shiftKey: true }),
    "open_aes_test"
  );
  // Turkish keyboard layout where key might differ while physical code stays KeyT/KeyI
  assert.equal(
    resolveShortcutAction({ key: "ı", code: "KeyI", ctrlKey: true, shiftKey: true }),
    "open_inspector"
  );
  assert.equal(
    resolveShortcutAction({ key: "T", code: "KeyT", ctrlKey: true, shiftKey: true }),
    "open_connection_test"
  );
  assert.equal(
    resolveShortcutAction({ key: "l", code: "KeyL", ctrlKey: true, shiftKey: true }),
    "export_logs"
  );
  assert.equal(
    resolveShortcutAction({ key: "o", code: "KeyO", ctrlKey: true, shiftKey: false }),
    "send_pdf"
  );
  assert.equal(
    resolveShortcutAction({ key: "R", code: "KeyR", ctrlKey: true, shiftKey: true }),
    "reconnect"
  );
  assert.equal(
    resolveShortcutAction({ key: "Escape", code: "Escape" }),
    "close_modal"
  );

  // Plain typing or Alt-modified chords must not trigger shortcuts
  assert.equal(resolveShortcutAction({ key: "b", code: "KeyB" }), null);
  assert.equal(
    resolveShortcutAction({ key: "b", code: "KeyB", ctrlKey: true, shiftKey: true, altKey: true }),
    null
  );
});

test("normalizeBenchmarkRows and formatBenchmarkCsv handle Python, Mock and optional partner fields", () => {
  const mixedPayload = {
    iterations: 10,
    results: [
      {
        method: "ml-kem-768",
        role: "client",
        sample_count: 10,
        avg_key_generation_ms: 0.21,
        avg_key_exchange_ms: 2.85,
        min_key_exchange_ms: 2.1,
        max_key_exchange_ms: 3.9,
        avg_bytes_sent: 1218,
        avg_bytes_received: 1542,
        avg_network_bytes: 2760,
      },
      {
        algorithm: "rsa,custom",
        runs: 5,
        key_generation_ms: 0.05,
        key_exchange_ms: 4.5,
        bytes_sent: 360,
        bytes_received: 780,
        failed_count: 1,
        server_avg_key_generation_ms: 45.2,
        simulated_mock: true,
      },
    ],
  };

  const rows = normalizeBenchmarkRows(mixedPayload);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].method, "ml-kem-768");
  assert.equal(rows[0].avg_network_bytes, 2760);
  assert.equal(rows[1].method, "rsa,custom");
  assert.equal(rows[1].sample_count, 5);
  assert.equal(rows[1].avg_network_bytes, 1140);
  assert.equal(rows[1].failed_count, 1);
  assert.equal(rows[1].server_avg_key_generation_ms, 45.2);

  const csv = formatBenchmarkCsv(mixedPayload);
  const lines = csv.trim().split("\n");
  assert.equal(lines.length, 3);
  assert.ok(lines[0].startsWith("method,role,sample_count,avg_key_generation_ms"));
  assert.ok(lines[1].includes("ml-kem-768,client,10,0.21,2.85"));
  assert.ok(lines[2].startsWith('"rsa,custom",client,5,'));
});

test("ChatStore tracks benchmark_result, aes_test_result, connecting state and redacts inspector exports", () => {
  const store = createChatStore({
    host: "127.0.0.1",
    port: 5050,
    client_id: "client-a",
    mode: "secure",
    algorithm: "ml-kem-768",
  });

  store.setConnectingState(true, true);
  assert.equal(store.getState().connection.connecting, true);
  assert.equal(store.getState().connection.reconnecting, true);

  store.applyIpcEvent({
    event: "connected",
    command_id: "cmd-1",
    timestamp_utc: "2026-12-15T09:00:00Z",
    payload: {
      client_id: "client-a",
      mode: "secure",
      algorithm: "ml-kem-768",
      server_fingerprint: "abcd".repeat(16),
      session_key: "super-secret-hex",
      nested: {
        private_key: "secret-priv",
        shared_secret: "secret-shared",
        pem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
      },
    },
  });

  const afterConn = store.getState();
  assert.equal(afterConn.connection.connecting, false);
  assert.equal(afterConn.connection.reconnecting, false);
  assert.equal(afterConn.connection.connected, true);

  store.setBenchmarkRunning(true);
  assert.equal(store.getState().benchmark.running, true);
  store.applyIpcEvent({
    event: "benchmark_result",
    command_id: "cmd-bench",
    payload: {
      iterations: 10,
      results: [
        {
          method: "ecdh",
          role: "client",
          sample_count: 10,
          avg_key_generation_ms: 0.3,
          avg_key_exchange_ms: 3.0,
          avg_network_bytes: 565,
        },
      ],
    },
  });
  assert.equal(store.getState().benchmark.running, false);
  assert.equal(store.getState().benchmark.lastResult.results[0].method, "ecdh");

  store.setAesTestRunning(true);
  store.applyIpcEvent({
    event: "aes_test_result",
    command_id: "cmd-aes",
    payload: {
      manual_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
      library_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
      match: true,
      manual_ms: 0.25,
      library_ms: 0.01,
    },
  });
  assert.equal(store.getState().aesTest.running, false);
  assert.equal(store.getState().aesTest.lastResult.match, true);

  assert.equal(store.getInspectorEvents("all").length, 3);
  assert.equal(store.getInspectorEvents("benchmark_result").length, 1);

  const exportedJson = formatInspectorLogExport(
    store.getInspectorEvents("all"),
    store.getState().connection,
    store.getState().settings
  );
  assert.equal(exportedJson.includes("super-secret-hex"), false);
  assert.equal(exportedJson.includes("secret-priv"), false);
  assert.equal(exportedJson.includes("secret-shared"), false);
  assert.equal(exportedJson.includes("BEGIN PRIVATE KEY"), false);
  assert.ok(exportedJson.includes("[REDACTED_PRIVATE_KEY]"));

  store.clearInspectorEvents();
  assert.equal(store.getInspectorEvents("all").length, 0);
});

test("resolvePackagedBridgeExecutable and PythonIpcBridge support packaged PyInstaller binary", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cryptology-packaged-test-"));
  try {
    const coreDir = path.join(tmpDir, "python-core");
    fs.mkdirSync(coreDir, { recursive: true });
    const binaryName = process.platform === "win32" ? "cryptology-client.exe" : "cryptology-client";
    const binaryPath = path.join(coreDir, binaryName);
    fs.writeFileSync(binaryPath, "#!/bin/sh\n", "utf8");

    const detected = resolvePackagedBridgeExecutable(tmpDir);
    assert.equal(detected, binaryPath);

    const spawnCalls = [];
    const fakeChild = createFakeChildProcess();
    const bridge = new PythonIpcBridge({
      resourcesPath: tmpDir,
      downloadsRoot: path.join(tmpDir, "downloads"),
      spawnFn: (cmd, args, opts) => {
        spawnCalls.push({ cmd, args, opts });
        return fakeChild;
      },
    });

    bridge.handleCommand({ id: "pkg-status", command: "get_status" });
    assert.equal(spawnCalls.length, 1);
    assert.equal(spawnCalls[0].cmd, binaryPath);
    assert.deepEqual(spawnCalls[0].args, []);
    assert.equal(spawnCalls[0].opts.shell, false);
    bridge.dispose();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("MockIpcBridge run_benchmark covers all 4 algorithms and run_aes_test verifies NIST vector", () => {
  const events = [];
  const bridge = new MockIpcBridge({
    onEvent: (ev) => events.push(ev),
    replyDelayMs: 0,
  });

  const benchRes = bridge.handleCommand({
    id: "mock-bench-1",
    command: "run_benchmark",
    payload: {
      algorithms: ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"],
      iterations: 10,
    },
  });
  assert.equal(benchRes.accepted, true);
  assert.equal(events[0].event, "benchmark_result");
  assert.equal(events[0].payload.results.length, 4);
  assert.deepEqual(
    events[0].payload.results.map((r) => r.method),
    ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"]
  );

  events.length = 0;
  const aesRes = bridge.handleCommand({
    id: "mock-aes-1",
    command: "run_aes_test",
    payload: {
      plaintext_hex: "00112233445566778899aabbccddeeff",
      key_hex: "000102030405060708090a0b0c0d0e0f",
    },
  });
  assert.equal(aesRes.accepted, true);
  assert.equal(events[0].event, "aes_test_result");
  assert.equal(events[0].payload.match, true);
  assert.equal(events[0].payload.manual_hex, "69c4e0d86a7b0430d8cdb78070b4c55a");
  assert.equal(events[0].payload.library_hex, "69c4e0d86a7b0430d8cdb78070b4c55a");

  assert.equal(validateHexBlock16("00112233445566778899AABBCCDDEEFF").valid, true);
  assert.equal(validateHexBlock16("1234").valid, false);
  bridge.dispose();
});

test("Theme helpers normalize and cycle across night, tinted, and day Telegram themes", () => {
  assert.deepEqual(AVAILABLE_THEMES, ["night", "tinted", "day"]);
  assert.ok(THEME_LABELS.night && THEME_LABELS.tinted && THEME_LABELS.day);

  assert.equal(normalizeTheme("TINTED"), "tinted");
  assert.equal(normalizeTheme("day"), "day");
  assert.equal(normalizeTheme("unknown-theme"), "night");
  assert.equal(normalizeTheme(null), "night");

  assert.equal(resolveNextTheme("night"), "tinted");
  assert.equal(resolveNextTheme("tinted"), "day");
  assert.equal(resolveNextTheme("day"), "night");
  assert.equal(resolveNextTheme("invalid"), "tinted");
});
