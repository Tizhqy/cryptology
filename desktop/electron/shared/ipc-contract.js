"use strict";

/**
 * Shared JSON Lines (NDJSON) IPC contract definitions, validators, and secret-hygiene
 * guards aligned with docs/IPC_CONTRACT.md.
 */

const IPC_COMMANDS = Object.freeze({
  CONNECT: "connect",
  DISCONNECT: "disconnect",
  SEND_MESSAGE: "send_message",
  SEND_FILE: "send_file",
  RUN_BENCHMARK: "run_benchmark",
  RUN_AES_TEST: "run_aes_test",
  GET_STATUS: "get_status",
});

const IPC_EVENTS = Object.freeze({
  CONNECTED: "connected",
  MESSAGE_RECEIVED: "message_received",
  FILE_PROGRESS: "file_progress",
  FILE_RECEIVED: "file_received",
  ACK: "ack",
  ERROR: "error",
  BENCHMARK_RESULT: "benchmark_result",
  AES_TEST_RESULT: "aes_test_result",
  STATUS: "status",
});

const ELECTRON_CHANNELS = Object.freeze({
  COMMAND: "cryptology:command",
  EVENT: "cryptology:event",
  PICK_PDF: "cryptology:pick-pdf",
  REVEAL_FILE: "cryptology:reveal-file",
  MOCK_SCENARIO: "cryptology:mock-scenario",
  BACKEND_INFO: "cryptology:backend-info",
  SWITCH_BACKEND: "cryptology:switch-backend",
  SAVE_EXPORT: "cryptology:save-export",
  TEST_CONNECTION: "cryptology:test-connection",
});

const SECURITY_MODES = Object.freeze(["insecure", "secure"]);
const KEY_EXCHANGE_ALGORITHMS = Object.freeze([
  "rsa-oaep",
  "dh-2048",
  "ecdh",
  "ml-kem-768",
]);
const CLIENT_IDS = Object.freeze(["client-a", "client-b"]);

const FORBIDDEN_SECRET_KEYS = new Set([
  "session_key",
  "private_key",
  "private_key_pem",
  "shared_secret",
  "raw_key",
  "aes_key",
  "secret_key",
  "ephemeral_private_key",
  "encapsulation_secret",
  "decapsulation_key",
  "master_secret",
  "hkdf_secret",
  "signing_key",
]);

const PEM_PRIVATE_PATTERN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i;
const HEX_32_BYTES_16_PATTERN = /^[0-9a-fA-F]{32}$/;
const HEX_64_SHA256_PATTERN = /^[0-9a-fA-F]{64}$/;

const VALID_COMMAND_SET = new Set(Object.values(IPC_COMMANDS));
const VALID_EVENT_SET = new Set(Object.values(IPC_EVENTS));

/**
 * Validate an outgoing command envelope before dispatching to mock or Python stdin.
 * Throws Error with descriptive message on invalid input.
 */
function validateCommandEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("IPC command envelope must be a JSON object.");
  }

  const { id, command, payload = {} } = envelope;
  if (id !== undefined && id !== null && (typeof id !== "string" || !id.trim())) {
    throw new Error("Command 'id' must be a non-empty string when provided.");
  }
  if (typeof command !== "string" || !VALID_COMMAND_SET.has(command)) {
    throw new Error(`Unsupported IPC command: ${String(command)}`);
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Command 'payload' must be a plain object.");
  }

  switch (command) {
    case IPC_COMMANDS.CONNECT:
      validateConnectPayload(payload);
      break;
    case IPC_COMMANDS.SEND_MESSAGE:
      if (typeof payload.text !== "string" || payload.text.trim().length === 0) {
        throw new Error("send_message requires a non-empty 'text' string.");
      }
      break;
    case IPC_COMMANDS.SEND_FILE:
      if (typeof payload.path !== "string" || payload.path.trim().length === 0) {
        throw new Error("send_file requires a non-empty 'path' string.");
      }
      if (!payload.path.trim().toLowerCase().endsWith(".pdf")) {
        throw new Error("send_file supports only '.pdf' files.");
      }
      break;
    case IPC_COMMANDS.RUN_BENCHMARK:
      validateBenchmarkPayload(payload);
      break;
    case IPC_COMMANDS.RUN_AES_TEST:
      validateAesTestPayload(payload);
      break;
    case IPC_COMMANDS.DISCONNECT:
    case IPC_COMMANDS.GET_STATUS:
      break;
    default:
      throw new Error(`Unhandled command validation: ${command}`);
  }

  return {
    ...(id ? { id: id.trim() } : {}),
    command,
    payload,
  };
}

function validateConnectPayload(payload) {
  const host = typeof payload.host === "string" ? payload.host.trim() : "";
  if (!host) {
    throw new Error("connect requires a non-empty 'host' string.");
  }
  const port = Number(payload.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("connect requires an integer 'port' between 1 and 65535.");
  }
  if (!CLIENT_IDS.includes(payload.client_id)) {
    throw new Error(`connect requires 'client_id' in [${CLIENT_IDS.join(", ")}].`);
  }
  if (!SECURITY_MODES.includes(payload.mode)) {
    throw new Error(`connect requires 'mode' in [${SECURITY_MODES.join(", ")}].`);
  }
  if (payload.mode === "secure" && !KEY_EXCHANGE_ALGORITHMS.includes(payload.algorithm)) {
    throw new Error(
      `connect in secure mode requires 'algorithm' in [${KEY_EXCHANGE_ALGORITHMS.join(", ")}].`
    );
  }
  if (
    payload.pinned_fingerprint !== undefined &&
    payload.pinned_fingerprint !== null &&
    payload.pinned_fingerprint !== ""
  ) {
    if (
      typeof payload.pinned_fingerprint !== "string" ||
      !HEX_64_SHA256_PATTERN.test(payload.pinned_fingerprint.trim())
    ) {
      throw new Error("pinned_fingerprint must be a 64-character SHA-256 hex string.");
    }
  }
}

function validateBenchmarkPayload(payload) {
  if (payload.iterations !== undefined) {
    if (!Number.isInteger(payload.iterations) || payload.iterations < 1 || payload.iterations > 100) {
      throw new Error("run_benchmark 'iterations' must be an integer between 1 and 100.");
    }
  }
  if (payload.algorithms !== undefined) {
    if (!Array.isArray(payload.algorithms) || payload.algorithms.length === 0) {
      throw new Error("run_benchmark 'algorithms' must be a non-empty array.");
    }
    for (const alg of payload.algorithms) {
      if (!KEY_EXCHANGE_ALGORITHMS.includes(alg)) {
        throw new Error(`Unsupported benchmark algorithm: ${String(alg)}`);
      }
    }
  }
}

function validateAesTestPayload(payload) {
  if (
    payload.plaintext_hex !== undefined &&
    (typeof payload.plaintext_hex !== "string" || !HEX_32_BYTES_16_PATTERN.test(payload.plaintext_hex))
  ) {
    throw new Error("plaintext_hex must be a 32-character hex string (16 bytes).");
  }
  if (
    payload.key_hex !== undefined &&
    (typeof payload.key_hex !== "string" || !HEX_32_BYTES_16_PATTERN.test(payload.key_hex))
  ) {
    throw new Error("key_hex must be a 32-character hex string (16 bytes).");
  }
}

/**
 * Recursively strip or reject forbidden secret fields / private PEM material
 * before sending any event payload to the renderer UI.
 */
function sanitizeEventPayload(value) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    if (PEM_PRIVATE_PATTERN.test(value)) {
      return "[REDACTED_PRIVATE_KEY]";
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeEventPayload(item));
  }
  if (typeof value === "object") {
    const clean = {};
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_SECRET_KEYS.has(key.toLowerCase())) {
        continue;
      }
      clean[key] = sanitizeEventPayload(entry);
    }
    return clean;
  }
  return value;
}

function createEventEnvelope(event, payload = {}, commandId = undefined) {
  if (!VALID_EVENT_SET.has(event)) {
    throw new Error(`Unsupported IPC event type: ${String(event)}`);
  }
  const envelope = {
    event,
    timestamp_utc: new Date().toISOString(),
    payload: sanitizeEventPayload(payload),
  };
  if (commandId) {
    envelope.command_id = String(commandId);
  }
  return envelope;
}

function serializeJsonLine(envelope) {
  return `${JSON.stringify(envelope)}\n`;
}

function parseJsonLine(rawLine) {
  if (typeof rawLine !== "string" || !rawLine.trim()) {
    throw new Error("Empty JSON Lines frame.");
  }
  const parsed = JSON.parse(rawLine);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JSON Lines frame must decode to an object.");
  }
  return parsed;
}

module.exports = {
  CLIENT_IDS,
  ELECTRON_CHANNELS,
  IPC_COMMANDS,
  IPC_EVENTS,
  KEY_EXCHANGE_ALGORITHMS,
  SECURITY_MODES,
  createEventEnvelope,
  parseJsonLine,
  sanitizeEventPayload,
  serializeJsonLine,
  validateCommandEnvelope,
};
