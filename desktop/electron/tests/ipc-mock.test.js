"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");

const {
  IPC_COMMANDS,
  IPC_EVENTS,
  createEventEnvelope,
  parseJsonLine,
  serializeJsonLine,
  validateCommandEnvelope,
} = require("../shared/ipc-contract");
const { getHardenedWebPreferences } = require("../main/window-security");
const { MOCK_SERVER_FINGERPRINT, MockIpcBridge } = require("../main/mock-bridge");

test("BrowserWindow security policy enforces contextIsolation, sandbox and disables nodeIntegration", () => {
  const preload = path.resolve(__dirname, "..", "preload", "preload.js");
  const prefs = getHardenedWebPreferences(preload);

  assert.equal(prefs.contextIsolation, true);
  assert.equal(prefs.nodeIntegration, false);
  assert.equal(prefs.nodeIntegrationInWorker, false);
  assert.equal(prefs.sandbox, true);
  assert.equal(prefs.webSecurity, true);
  assert.throws(() => getHardenedWebPreferences("relative/preload.js"), /absolute file path/);
});

test("IPC contract validator accepts valid commands and rejects malformed payloads", () => {
  const validConnect = validateCommandEnvelope({
    id: "cmd-1",
    command: IPC_COMMANDS.CONNECT,
    payload: {
      host: "127.0.0.1",
      port: 5050,
      client_id: "client-a",
      mode: "secure",
      algorithm: "ml-kem-768",
    },
  });
  assert.equal(validConnect.command, "connect");
  assert.equal(validConnect.id, "cmd-1");

  assert.throws(
    () =>
      validateCommandEnvelope({
        command: "connect",
        payload: { host: "", port: 5050, client_id: "client-a", mode: "insecure" },
      }),
    /non-empty 'host'/
  );

  assert.throws(
    () =>
      validateCommandEnvelope({
        command: "connect",
        payload: { host: "127.0.0.1", port: 70000, client_id: "client-a", mode: "insecure" },
      }),
    /port/
  );

  assert.throws(
    () =>
      validateCommandEnvelope({
        command: "connect",
        payload: {
          host: "127.0.0.1",
          port: 5050,
          client_id: "client-a",
          mode: "secure",
          algorithm: "invalid-kex",
        },
      }),
    /algorithm/
  );

  assert.throws(
    () =>
      validateCommandEnvelope({
        command: "send_file",
        payload: { path: "C:\\temp\\notes.txt" },
      }),
    /only '\.pdf'/
  );
});

test("Event envelope enforces secret hygiene and NDJSON framing", () => {
  const envelope = createEventEnvelope(
    IPC_EVENTS.CONNECTED,
    {
      client_id: "client-a",
      session_key: "00112233445566778899aabbccddeeff",
      private_key: "top-secret",
      nested: {
        shared_secret: "deadbeef",
        pem_leak: "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
        safe_field: "visible",
      },
    },
    "cmd-42"
  );

  assert.equal(envelope.command_id, "cmd-42");
  assert.equal(envelope.payload.session_key, undefined);
  assert.equal(envelope.payload.private_key, undefined);
  assert.equal(envelope.payload.nested.shared_secret, undefined);
  assert.equal(envelope.payload.nested.pem_leak, "[REDACTED_PRIVATE_KEY]");
  assert.equal(envelope.payload.nested.safe_field, "visible");

  const line = serializeJsonLine(envelope);
  assert.ok(line.endsWith("\n"));
  assert.equal(line.trim().includes("\n"), false);
  const decoded = parseJsonLine(line);
  assert.equal(decoded.event, "connected");
});

test("MockIpcBridge handles connect, dual ACK messaging, algorithm reconnect, scenarios and disconnect", () => {
  const events = [];
  const bridge = new MockIpcBridge({
    onEvent: (ev) => events.push(ev),
    autoPeerReply: true,
    replyDelayMs: 0,
  });

  // Sending before connecting emits NOT_CONNECTED error
  const beforeConnect = bridge.handleCommand({
    id: "cmd-err",
    command: "send_message",
    payload: { text: "Hello too early" },
  });
  assert.equal(beforeConnect.accepted, false);
  assert.equal(events.at(-1).event, "error");
  assert.equal(events.at(-1).payload.code, "NOT_CONNECTED");

  // Connect in secure mode with rsa-oaep
  events.length = 0;
  const connected = bridge.handleCommand({
    id: "cmd-conn-1",
    command: "connect",
    payload: {
      host: "127.0.0.1",
      port: 5050,
      client_id: "client-a",
      mode: "secure",
      algorithm: "rsa-oaep",
      pinned_fingerprint: MOCK_SERVER_FINGERPRINT,
    },
  });
  assert.equal(connected.accepted, true);
  assert.equal(events[0].event, "connected");
  assert.equal(events[0].payload.algorithm, "rsa-oaep");
  assert.ok(events[0].payload.metrics.network_bytes > 0);
  assert.equal(events[1].event, "status");
  assert.equal(events[1].payload.session_established, true);

  // Send message emits server_received ACK, receiver_delivered ACK, and simulated peer reply
  events.length = 0;
  const sent = bridge.handleCommand({
    id: "cmd-msg-1",
    command: "send_message",
    payload: { text: "Selam Client B" },
  });
  assert.equal(sent.accepted, true);
  const ackStages = events.filter((e) => e.event === "ack").map((e) => e.payload.ack_stage);
  assert.deepEqual(ackStages, ["server_received", "receiver_delivered"]);
  const peerReply = events.find((e) => e.event === "message_received");
  assert.ok(peerReply);
  assert.equal(peerReply.payload.sender_id, "client-b");
  assert.equal(peerReply.payload.encrypted, true);

  // Reconnect with a new algorithm (ml-kem-768) updates active status cleanly
  events.length = 0;
  bridge.handleCommand({
    id: "cmd-conn-2",
    command: "connect",
    payload: {
      host: "127.0.0.1",
      port: 5050,
      client_id: "client-a",
      mode: "secure",
      algorithm: "ml-kem-768",
    },
  });
  assert.equal(events[0].event, "connected");
  assert.equal(events[0].payload.algorithm, "ml-kem-768");

  // Trigger mock incoming PDF scenario (emits progressive file_progress chunks then file_received)
  events.length = 0;
  const scenarioResult = bridge.triggerScenario("incoming_pdf", { file_name: "deneme.pdf" });
  assert.equal(scenarioResult.triggered, true);
  const progressPercents = events
    .filter((e) => e.event === "file_progress")
    .map((e) => e.payload.percent);
  assert.deepEqual(progressPercents, [33, 67, 100]);
  assert.equal(events.at(-1).event, "file_received");
  assert.equal(events.at(-1).payload.file_name, "deneme.pdf");

  // Disconnect clears active session
  events.length = 0;
  bridge.handleCommand({ id: "cmd-disc", command: "disconnect" });
  assert.equal(events[0].event, "status");
  assert.equal(events[0].payload.connected, false);
  assert.equal(events[0].payload.session_established, false);

  bridge.dispose();
});
