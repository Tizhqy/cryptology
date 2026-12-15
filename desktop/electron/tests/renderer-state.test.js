"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");

const { createChatStore, shouldReconnect } = require("../renderer/chat-store");

test("ChatStore initializes Telegram-like peer and system conversations cleanly empty", () => {
  const store = createChatStore({
    host: "127.0.0.1",
    port: 5050,
    client_id: "client-a",
    mode: "secure",
    algorithm: "ml-kem-768",
  });

  const state = store.getState();
  assert.equal(state.activeConversationId, "peer");
  assert.equal(state.conversations.peer.title, "Client B");
  assert.equal(state.conversations.peer.initials, "CB");
  assert.equal(state.conversations.peer.messages.length, 0);
  assert.equal(state.conversations.system.messages.length, 0);
  assert.equal(store.getVisibleConversations().length, 2);

  store.setSearchQuery("Günlüğü");
  const filtered = store.getVisibleConversations();
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, "system");
});

test("shouldReconnect detects host, port, client_id, mode, or algorithm changes when connected", () => {
  const base = {
    host: "127.0.0.1",
    port: 5050,
    client_id: "client-a",
    mode: "secure",
    algorithm: "rsa-oaep",
  };

  assert.equal(shouldReconnect(base, { ...base }, true), false);
  assert.equal(shouldReconnect(base, { ...base, algorithm: "ml-kem-768" }, false), false);
  assert.equal(shouldReconnect(base, { ...base, algorithm: "ml-kem-768" }, true), true);
  assert.equal(shouldReconnect(base, { ...base, mode: "insecure" }, true), true);
  assert.equal(shouldReconnect(base, { ...base, host: "18.192.10.20" }, true), true);
  assert.equal(shouldReconnect(base, { ...base, client_id: "client-b" }, true), true);
});

test("ChatStore processes connected, dual ACK delivery ticks, unread counts, and file_received events", () => {
  const store = createChatStore({ client_id: "client-a", mode: "secure", algorithm: "ecdh" });

  store.applyIpcEvent({
    event: "connected",
    timestamp_utc: "2026-12-10T19:00:00Z",
    payload: {
      client_id: "client-a",
      mode: "secure",
      algorithm: "ecdh",
      server_fingerprint: "abcd",
      metrics: { key_exchange_ms: 3.1, network_bytes: 565 },
    },
  });

  assert.equal(store.getState().connection.connected, true);
  assert.equal(store.getState().connection.algorithm, "ecdh");

  // Record outgoing message and advance delivery ticks via ACK events
  store.recordOutgoingMessage("msg-101", "Merhaba Client B!", true);
  assert.equal(
    store.getState().conversations.peer.messages.at(-1).deliveryStage,
    "sending"
  );

  store.applyIpcEvent({
    event: "ack",
    payload: { message_id: "msg-101", ack_stage: "server_received" },
  });
  assert.equal(
    store.getState().conversations.peer.messages.at(-1).deliveryStage,
    "server_received"
  );

  store.applyIpcEvent({
    event: "ack",
    payload: { message_id: "msg-101", ack_stage: "receiver_delivered", receiver_id: "client-b" },
  });
  assert.equal(
    store.getState().conversations.peer.messages.at(-1).deliveryStage,
    "receiver_delivered"
  );

  // Switch to system channel so incoming peer messages increment unread badge
  store.selectConversation("system");
  assert.equal(store.getState().conversations.system.unreadCount, 0);

  store.applyIpcEvent({
    event: "message_received",
    timestamp_utc: "2026-12-10T19:01:00Z",
    payload: {
      sender_id: "client-b",
      message_id: "in-202",
      text: "Mesajın ulaştı!",
      encrypted: true,
    },
  });
  store.applyIpcEvent({
    event: "file_received",
    timestamp_utc: "2026-12-10T19:02:00Z",
    payload: {
      sender_id: "client-b",
      file_id: "pdf-303",
      file_name: "sonuc.pdf",
      saved_path: "downloads/sonuc.pdf",
      sha256: "a".repeat(64),
      file_size: 8192,
      encrypted: true,
    },
  });

  assert.equal(store.getState().conversations.peer.unreadCount, 2);

  // Switching back to peer clears unread count
  store.selectConversation("peer");
  assert.equal(store.getState().conversations.peer.unreadCount, 0);
  assert.equal(
    store.getState().conversations.peer.messages.at(-1).file.file_name,
    "sonuc.pdf"
  );
});

test("ChatStore correlates async Python ACK without pre-assigned ID and transitions to offline on fatal error", () => {
  const store = createChatStore({ client_id: "client-a", mode: "secure", algorithm: "ml-kem-768" });
  store.applyIpcEvent({
    event: "connected",
    payload: { client_id: "client-a", mode: "secure", algorithm: "ml-kem-768" },
  });
  assert.equal(store.getState().connection.online, true);

  // Queue message with null server ID (as when dispatching async JSON Lines to Python stdin)
  store.recordOutgoingMessage(null, "Asenkron Python mesajı", true, "cmd-async-1");
  assert.equal(store.getState().conversations.peer.messages.at(-1).deliveryStage, "sending");

  // Incoming Python server_received ACK binds its generated message_id to the pending message
  store.applyIpcEvent({
    event: "ack",
    payload: { message_id: "py-generated-id-1", ack_stage: "server_received" },
  });
  const boundMsg = store.getState().conversations.peer.messages.at(-1);
  assert.equal(boundMsg.id, "py-generated-id-1");
  assert.equal(boundMsg.deliveryStage, "server_received");

  // Queue a second message and trigger a fatal connection drop before ACK arrives
  store.recordOutgoingMessage(null, "Kopma öncesi mesaj", true, "cmd-async-2");
  store.applyIpcEvent({
    event: "error",
    payload: { code: "CONNECTION_DROPPED", detail: "Socket closed", fatal: true },
  });

  const afterDrop = store.getState();
  assert.equal(afterDrop.connection.connected, false);
  assert.equal(afterDrop.connection.online, false);
  assert.equal(afterDrop.connection.session_established, false);
  // In-flight message was marked failed, followed by a system disconnect notice
  const failedMsg = afterDrop.conversations.peer.messages.find((m) => m.commandId === "cmd-async-2");
  assert.equal(failedMsg.deliveryStage, "failed");
});

test("ChatStore tracks multi-chunk outgoing and incoming PDF progress and upgrades incoming bubble in place", () => {
  const store = createChatStore({ client_id: "client-a", mode: "secure", algorithm: "rsa-oaep" });
  store.applyIpcEvent({
    event: "connected",
    payload: { client_id: "client-a", mode: "secure", algorithm: "rsa-oaep" },
  });

  // Outgoing PDF starts unbound (null fileId), then binds on first send file_progress
  store.recordOutgoingFile(null, "odev.pdf", true, "cmd-pdf-1");
  store.applyIpcEvent({
    event: "file_progress",
    payload: {
      direction: "send",
      file_id: "f-send-1",
      file_name: "odev.pdf",
      bytes_processed: 4096,
      total_bytes: 8192,
      percent: 50,
    },
  });
  let outgoingPdf = store.getState().conversations.peer.messages.at(-1);
  assert.equal(outgoingPdf.id, "f-send-1");
  assert.equal(outgoingPdf.file.percent, 50);

  store.applyIpcEvent({
    event: "file_progress",
    payload: {
      direction: "send",
      file_id: "f-send-1",
      file_name: "odev.pdf",
      bytes_processed: 8192,
      total_bytes: 8192,
      percent: 100,
    },
  });
  store.applyIpcEvent({
    event: "ack",
    payload: { message_id: "f-send-1", ack_stage: "receiver_delivered" },
  });
  outgoingPdf = store.getState().conversations.peer.messages.at(-1);
  assert.equal(outgoingPdf.file.percent, 100);
  assert.equal(outgoingPdf.deliveryStage, "receiver_delivered");

  // Incoming PDF emits multiple receive progress chunks and then file_received without duplicating bubble
  const countBeforeIncoming = store.getState().conversations.peer.messages.length;
  store.applyIpcEvent({
    event: "file_progress",
    payload: {
      direction: "receive",
      file_id: "f-recv-9",
      file_name: "gelen_rapor.pdf",
      bytes_processed: 4096,
      total_bytes: 12288,
      percent: 33.3,
    },
  });
  assert.equal(store.getState().conversations.peer.messages.length, countBeforeIncoming + 1);
  assert.equal(store.getState().conversations.peer.messages.at(-1).file.percent, 33.3);

  store.applyIpcEvent({
    event: "file_received",
    payload: {
      sender_id: "client-b",
      file_id: "f-recv-9",
      file_name: "gelen_rapor.pdf",
      saved_path: "downloads/f-recv-9_gelen_rapor.pdf",
      sha256: "b".repeat(64),
      file_size: 12288,
      encrypted: true,
    },
  });

  const messagesAfterComplete = store.getState().conversations.peer.messages;
  assert.equal(messagesAfterComplete.length, countBeforeIncoming + 1);
  const completedIncoming = messagesAfterComplete.at(-1);
  assert.equal(completedIncoming.file.percent, 100);
  assert.equal(completedIncoming.file.saved_path, "downloads/f-recv-9_gelen_rapor.pdf");
  assert.equal(completedIncoming.file.sha256, "b".repeat(64));
});

test("ChatStore stores live benchmark_result and aes_test_result payloads for Lab Tests menu", () => {
  const store = createChatStore();
  store.applyIpcEvent({
    event: "benchmark_result",
    timestamp_utc: "2026-12-15T09:00:00Z",
    payload: {
      iterations: 10,
      simulated_mock: false,
      timer_source: "time.perf_counter_ns",
      results: [
        {
          method: "ml-kem-768",
          sample_count: 10,
          failed_attempts: 0,
          avg_server_key_generation_ms: 0.14,
          avg_client_key_generation_ms: 0.18,
          avg_key_exchange_ms: 2.41,
          avg_network_bytes: 2760,
        },
      ],
      summary_csv_path: "results/benchmark_summary.csv",
    },
  });

  store.applyIpcEvent({
    event: "aes_test_result",
    timestamp_utc: "2026-12-15T09:00:01Z",
    payload: {
      manual_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
      library_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
      match: true,
      manual_ms: 0.35,
      library_ms: 0.02,
    },
  });

  const state = store.getState();
  assert.ok(state.lastBenchmarkResult);
  assert.equal(state.lastBenchmarkResult.simulated_mock, false);
  assert.equal(state.lastBenchmarkResult.results[0].method, "ml-kem-768");
  assert.ok(state.lastAesTestResult);
  assert.equal(state.lastAesTestResult.match, true);
});
