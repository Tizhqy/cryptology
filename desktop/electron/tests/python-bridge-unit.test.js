"use strict";

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { PassThrough } = require("node:stream");
const test = require("node:test");

const { PythonIpcBridge } = require("../main/python-bridge");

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

test("PythonIpcBridge spawns Python with shell: false, UTF-8 env, and frames chunked NDJSON safely", () => {
  const spawnCalls = [];
  const fakeChild = createFakeChildProcess();
  const receivedEvents = [];
  const stderrLines = [];

  const bridge = new PythonIpcBridge({
    pythonExecutable: "python-custom",
    bridgeScriptPath: "/repo/src/clients/client-app/client_bridge.py",
    repoRoot: "/repo",
    downloadsRoot: "/repo/downloads",
    onEvent: (ev) => receivedEvents.push(ev),
    onStderr: (line) => stderrLines.push(line),
    spawnFn: (cmd, args, opts) => {
      spawnCalls.push({ cmd, args, opts });
      return fakeChild;
    },
  });

  const writtenStdin = [];
  fakeChild.stdin.on("data", (chunk) => writtenStdin.push(chunk.toString("utf8")));

  const result = bridge.handleCommand({
    id: "cmd-live-1",
    command: "connect",
    payload: {
      host: "127.0.0.1",
      port: 5050,
      client_id: "client-a",
      mode: "secure",
      algorithm: "ml-kem-768",
    },
  });

  assert.equal(result.accepted, true);
  assert.equal(result.mode, "python");
  assert.equal(spawnCalls.length, 1);
  assert.equal(spawnCalls[0].cmd, "python-custom");
  assert.equal(spawnCalls[0].opts.shell, false);
  assert.equal(spawnCalls[0].opts.windowsHide, true);
  assert.equal(spawnCalls[0].opts.env.PYTHONUTF8, "1");
  assert.equal(spawnCalls[0].opts.env.PYTHONUNBUFFERED, "1");

  const sentJson = JSON.parse(writtenStdin.join("").trim());
  assert.equal(sentJson.command, "connect");
  assert.ok(sentJson.payload.downloads_dir.includes("client-a"));

  // Simulate fragmented stdout NDJSON chunks including a secret field that must be stripped
  fakeChild.stdout.write('{"event":"conn');
  fakeChild.stdout.write(
    'ected","command_id":"cmd-live-1","payload":{"client_id":"client-a","session_key":"top-secret"}}\r\n'
  );
  fakeChild.stdout.write('{"event":"status","payload":{"connected":true,"client_id":"client-a"}}\n');

  assert.equal(receivedEvents.length, 2);
  assert.equal(receivedEvents[0].event, "connected");
  assert.equal(receivedEvents[0].command_id, "cmd-live-1");
  assert.equal(receivedEvents[0].payload.session_key, undefined);
  assert.equal(receivedEvents[1].event, "status");
  assert.equal(receivedEvents[1].payload.connected, true);

  // Stderr diagnostics stay strictly out of stdout IPC events
  fakeChild.stderr.write("[ipc-bridge] Diagnostic log line\n");
  assert.equal(stderrLines.length, 1);
  assert.equal(stderrLines[0], "[ipc-bridge] Diagnostic log line");
  assert.equal(receivedEvents.length, 2);

  // Clean dispose suppresses unexpected-exit error emission
  bridge.dispose();
  assert.equal(receivedEvents.length, 2);
});

test("PythonIpcBridge emits fatal PYTHON_BRIDGE_EXITED and offline status on unexpected crash", () => {
  const fakeChild = createFakeChildProcess();
  const events = [];

  const bridge = new PythonIpcBridge({
    pythonExecutable: "python-custom",
    bridgeScriptPath: "/repo/client_bridge.py",
    onEvent: (ev) => events.push(ev),
    onStderr: () => {},
    spawnFn: () => fakeChild,
  });

  bridge.handleCommand({ id: "cmd-status", command: "get_status" });

  // Simulate unexpected non-zero crash
  fakeChild.exitCode = 1;
  fakeChild.emit("close", 1, null);

  assert.equal(events.length, 2);
  assert.equal(events[0].event, "error");
  assert.equal(events[0].payload.code, "PYTHON_BRIDGE_EXITED");
  assert.equal(events[0].payload.fatal, true);
  assert.equal(events[1].event, "status");
  assert.equal(events[1].payload.connected, false);
});
