"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");

const { createChatStore, shouldReconnect } = require("../renderer/chat-store");

test("ChatStore initializes Telegram-like peer and system conversations with mock starter messages", () => {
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
  assert.ok(state.conversations.peer.messages.length >= 2);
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
