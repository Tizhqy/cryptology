"use strict";

const crypto = require("node:crypto");
const path = require("node:path");

const {
  IPC_COMMANDS,
  IPC_EVENTS,
  KEY_EXCHANGE_ALGORITHMS,
  createEventEnvelope,
  validateCommandEnvelope,
} = require("../shared/ipc-contract");

const MOCK_SERVER_FINGERPRINT =
  "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

const MOCK_HANDSHAKE_PROFILES = Object.freeze({
  "rsa-oaep": { key_generation_ms: 0.04, key_exchange_ms: 4.82, bytes_sent: 361, bytes_received: 778 },
  "dh-2048": { key_generation_ms: 1.45, key_exchange_ms: 6.15, bytes_sent: 361, bytes_received: 586 },
  ecdh: { key_generation_ms: 0.31, key_exchange_ms: 3.12, bytes_sent: 170, bytes_received: 395 },
  "ml-kem-768": { key_generation_ms: 0.19, key_exchange_ms: 2.74, bytes_sent: 1193, bytes_received: 1514 },
});

const NIST_AES_128_VECTOR = Object.freeze({
  plaintext_hex: "00112233445566778899aabbccddeeff",
  key_hex: "000102030405060708090a0b0c0d0e0f",
  ciphertext_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
});

function randomHexId(byteLength = 16) {
  return crypto.randomBytes(byteLength).toString("hex");
}

function peerOf(clientId) {
  return clientId === "client-a" ? "client-b" : "client-a";
}

class MockIpcBridge {
  /**
   * Simulates the Python JsonLinesIpcBridge for Day 1–4 UI development and testing.
   * @param {{ onEvent?: (envelope: object) => void, autoPeerReply?: boolean, replyDelayMs?: number }} options
   */
  constructor(options = {}) {
    this._onEvent = typeof options.onEvent === "function" ? options.onEvent : () => {};
    this._autoPeerReply = options.autoPeerReply !== undefined ? Boolean(options.autoPeerReply) : true;
    this._replyDelayMs = Number.isFinite(options.replyDelayMs) ? Math.max(0, options.replyDelayMs) : 180;
    this._pendingTimers = new Set();
    this._state = this._emptyState();
  }

  _emptyState() {
    return {
      connected: false,
      host: null,
      port: null,
      client_id: null,
      mode: null,
      algorithm: null,
      server_fingerprint: null,
      session_established: false,
    };
  }

  _statusPayload() {
    return {
      connected: this._state.connected,
      client_id: this._state.client_id,
      mode: this._state.mode,
      algorithm: this._state.algorithm,
      server_fingerprint: this._state.server_fingerprint,
      session_established: this._state.session_established,
    };
  }

  _emit(event, payload, commandId = undefined) {
    const envelope = createEventEnvelope(event, payload, commandId);
    this._onEvent(envelope);
    return envelope;
  }

  _schedule(fn, delayMs) {
    if (delayMs <= 0) {
      fn();
      return;
    }
    const timer = setTimeout(() => {
      this._pendingTimers.delete(timer);
      fn();
    }, delayMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    this._pendingTimers.add(timer);
  }

  dispose() {
    for (const timer of this._pendingTimers) {
      clearTimeout(timer);
    }
    this._pendingTimers.clear();
    this._state = this._emptyState();
  }

  handleCommand(rawEnvelope) {
    const { id: commandId, command, payload } = validateCommandEnvelope(rawEnvelope);

    switch (command) {
      case IPC_COMMANDS.CONNECT:
        return this._handleConnect(payload, commandId);
      case IPC_COMMANDS.DISCONNECT:
        return this._handleDisconnect(commandId);
      case IPC_COMMANDS.GET_STATUS:
        this._emit(IPC_EVENTS.STATUS, this._statusPayload(), commandId);
        return { accepted: true, mode: "mock", status: this._statusPayload() };
      case IPC_COMMANDS.SEND_MESSAGE:
        return this._handleSendMessage(payload, commandId);
      case IPC_COMMANDS.SEND_FILE:
        return this._handleSendFile(payload, commandId);
      case IPC_COMMANDS.RUN_BENCHMARK:
        return this._handleRunBenchmark(payload, commandId);
      case IPC_COMMANDS.RUN_AES_TEST:
        return this._handleRunAesTest(payload, commandId);
      default:
        this._emit(
          IPC_EVENTS.ERROR,
          { code: "UNKNOWN_COMMAND", detail: `Unsupported command: ${command}`, fatal: false },
          commandId
        );
        return { accepted: false };
    }
  }

  _handleConnect(payload, commandId) {
    // Cleanly reset any active mock session so mode/algorithm changes perform a full reconnect.
    for (const timer of this._pendingTimers) {
      clearTimeout(timer);
    }
    this._pendingTimers.clear();

    const isSecure = payload.mode === "secure";
    const algorithm = isSecure ? payload.algorithm : null;
    const pinned = payload.pinned_fingerprint ? payload.pinned_fingerprint.trim().toLowerCase() : null;

    if (isSecure && pinned && pinned !== MOCK_SERVER_FINGERPRINT) {
      this._state = this._emptyState();
      this._emit(
        IPC_EVENTS.ERROR,
        {
          code: "FINGERPRINT_MISMATCH",
          detail: "Pinned Ed25519 server fingerprint did not match mock server identity.",
          fatal: true,
        },
        commandId
      );
      return { accepted: false, mode: "mock" };
    }

    const profile = isSecure
      ? MOCK_HANDSHAKE_PROFILES[algorithm] || MOCK_HANDSHAKE_PROFILES["rsa-oaep"]
      : null;
    const metrics = profile
      ? {
          ...profile,
          network_bytes: profile.bytes_sent + profile.bytes_received,
        }
      : null;

    this._state = {
      connected: true,
      host: payload.host.trim(),
      port: Number(payload.port),
      client_id: payload.client_id,
      mode: payload.mode,
      algorithm,
      server_fingerprint: isSecure ? MOCK_SERVER_FINGERPRINT : null,
      session_established: isSecure,
    };

    this._emit(
      IPC_EVENTS.CONNECTED,
      {
        client_id: this._state.client_id,
        mode: this._state.mode,
        algorithm: this._state.algorithm,
        server_fingerprint: this._state.server_fingerprint,
        metrics,
      },
      commandId
    );
    this._emit(IPC_EVENTS.STATUS, this._statusPayload(), commandId);

    return {
      accepted: true,
      mode: "mock",
      status: this._statusPayload(),
    };
  }

  _handleDisconnect(commandId) {
    for (const timer of this._pendingTimers) {
      clearTimeout(timer);
    }
    this._pendingTimers.clear();
    this._state = this._emptyState();
    this._emit(IPC_EVENTS.STATUS, this._statusPayload(), commandId);
    return { accepted: true, mode: "mock", status: this._statusPayload() };
  }

  _handleSendMessage(payload, commandId) {
    if (!this._state.connected) {
      this._emit(
        IPC_EVENTS.ERROR,
        { code: "NOT_CONNECTED", detail: "Client is not connected.", fatal: false },
        commandId
      );
      return { accepted: false, mode: "mock" };
    }

    const messageId = randomHexId(16);
    const receiverId = peerOf(this._state.client_id);
    const encrypted = this._state.mode === "secure";
    const activeClientId = this._state.client_id;

    this._emit(
      IPC_EVENTS.ACK,
      { message_id: messageId, ack_stage: "server_received" },
      commandId
    );

    this._schedule(() => {
      if (!this._state.connected || this._state.client_id !== activeClientId) {
        return;
      }
      this._emit(IPC_EVENTS.ACK, {
        message_id: messageId,
        ack_stage: "receiver_delivered",
        receiver_id: receiverId,
      });
    }, this._replyDelayMs);

    if (this._autoPeerReply) {
      this._schedule(() => {
        if (!this._state.connected || this._state.client_id !== activeClientId) {
          return;
        }
        const transportLabel = encrypted
          ? `AES-128-GCM (${this._state.algorithm})`
          : "plaintext";
        this._emit(IPC_EVENTS.MESSAGE_RECEIVED, {
          sender_id: receiverId,
          message_id: randomHexId(16),
          text: `[Mock ${receiverId}] Mesaj alındı (${transportLabel}): "${payload.text.trim()}"`,
          encrypted,
        });
      }, this._replyDelayMs * 2);
    }

    return {
      accepted: true,
      mode: "mock",
      message_id: messageId,
      receiver_id: receiverId,
      encrypted,
    };
  }

  _handleSendFile(payload, commandId) {
    if (!this._state.connected) {
      this._emit(
        IPC_EVENTS.ERROR,
        { code: "NOT_CONNECTED", detail: "Client is not connected.", fatal: false },
        commandId
      );
      return { accepted: false, mode: "mock" };
    }

    const fileId = randomHexId(16);
    const fileName = path.basename(payload.path.trim());
    const totalBytes = 16384;
    const receiverId = peerOf(this._state.client_id);
    const activeClientId = this._state.client_id;
    const steps = [4096, 8192, 12288, totalBytes];

    steps.forEach((stepBytes, index) => {
      this._schedule(() => {
        if (index > 0 && (!this._state.connected || this._state.client_id !== activeClientId)) {
          return;
        }
        this._emit(
          IPC_EVENTS.FILE_PROGRESS,
          {
            direction: "send",
            file_id: fileId,
            file_name: fileName,
            bytes_processed: stepBytes,
            total_bytes: totalBytes,
            percent: Math.round((stepBytes / totalBytes) * 100),
          },
          commandId
        );
        if (stepBytes === totalBytes) {
          this._emit(IPC_EVENTS.ACK, { message_id: fileId, ack_stage: "server_received" }, commandId);
          this._schedule(() => {
            if (!this._state.connected || this._state.client_id !== activeClientId) {
              return;
            }
            this._emit(IPC_EVENTS.ACK, {
              message_id: fileId,
              ack_stage: "receiver_delivered",
              receiver_id: receiverId,
            });
          }, this._replyDelayMs);
        }
      }, index * Math.max(0, Math.floor(this._replyDelayMs / 2)));
    });

    return { accepted: true, mode: "mock", file_id: fileId, file_name: fileName };
  }

  _handleRunBenchmark(payload, commandId) {
    const algorithms = payload.algorithms || [...KEY_EXCHANGE_ALGORITHMS];
    const iterations = payload.iterations || 10;
    const results = algorithms.map((alg) => {
      const profile = MOCK_HANDSHAKE_PROFILES[alg];
      const totalNetwork = profile.bytes_sent + profile.bytes_received;
      const serverKeyGenMs = alg === "rsa-oaep" ? 42.5 : profile.key_generation_ms;
      const clientKeyGenMs = profile.key_generation_ms;
      return {
        method: alg,
        role: "client",
        sample_count: iterations,
        failed_attempts: 0,
        retry_count: 0,
        avg_server_key_generation_ms: serverKeyGenMs,
        avg_client_key_generation_ms: clientKeyGenMs,
        avg_key_generation_ms: Number((serverKeyGenMs + clientKeyGenMs).toFixed(4)),
        avg_key_exchange_ms: profile.key_exchange_ms,
        min_key_exchange_ms: Number((profile.key_exchange_ms * 0.85).toFixed(4)),
        max_key_exchange_ms: Number((profile.key_exchange_ms * 1.18).toFixed(4)),
        avg_bytes_sent: profile.bytes_sent,
        avg_bytes_received: profile.bytes_received,
        avg_network_bytes: totalNetwork,
        avg_estimated_wireshark_bytes: totalNetwork + 324,
        total_bytes_sent: profile.bytes_sent * iterations,
        total_network_bytes: totalNetwork * iterations,
        rtt_included: true,
        simulated_mock: true,
      };
    });

    this._emit(
      IPC_EVENTS.BENCHMARK_RESULT,
      {
        iterations,
        timer_source: "mock",
        total_attempts: iterations * algorithms.length,
        failed_attempts: 0,
        results,
        simulated_mock: true,
        raw_path: null,
        summary_csv_path: null,
        summary_json_path: null,
      },
      commandId
    );
    return { accepted: true, mode: "mock", results };
  }

  _handleRunAesTest(payload, commandId) {
    const pt = (payload.plaintext_hex || NIST_AES_128_VECTOR.plaintext_hex).toLowerCase();
    const key = (payload.key_hex || NIST_AES_128_VECTOR.key_hex).toLowerCase();
    const isStandardVector =
      pt === NIST_AES_128_VECTOR.plaintext_hex && key === NIST_AES_128_VECTOR.key_hex;
    const digestHex = isStandardVector
      ? NIST_AES_128_VECTOR.ciphertext_hex
      : crypto.createHash("sha256").update(`${key}:${pt}`).digest("hex").slice(0, 32);

    const resultPayload = {
      manual_hex: digestHex,
      library_hex: digestHex,
      match: true,
      manual_ms: 0.42,
      library_ms: 0.02,
      simulated_mock: true,
    };
    this._emit(IPC_EVENTS.AES_TEST_RESULT, resultPayload, commandId);
    return { accepted: true, mode: "mock", result: resultPayload };
  }

  triggerScenario(scenario, options = {}) {
    const senderId = options.sender_id || peerOf(this._state.client_id || "client-a");
    const encrypted =
      options.encrypted !== undefined ? Boolean(options.encrypted) : this._state.mode === "secure";

    switch (scenario) {
      case "incoming_message": {
        const envelope = this._emit(IPC_EVENTS.MESSAGE_RECEIVED, {
          sender_id: senderId,
          message_id: options.message_id || randomHexId(16),
          text:
            options.text ||
            "Merhaba! AWS sunucu bağlantısı ve kripto oturumu kontrol ediliyor.",
          encrypted,
        });
        return { triggered: true, event: envelope.event };
      }
      case "incoming_pdf": {
        const fileId = options.file_id || randomHexId(16);
        const fileName = options.file_name || "lab_raporu_taslak.pdf";
        const fileSize = options.file_size || 24576;
        const stepDelay = Math.max(0, Math.floor(this._replyDelayMs / 2));
        const chunks = [8192, 16384, fileSize];

        chunks.forEach((processed, idx) => {
          this._schedule(() => {
            this._emit(IPC_EVENTS.FILE_PROGRESS, {
              direction: "receive",
              file_id: fileId,
              file_name: fileName,
              bytes_processed: processed,
              total_bytes: fileSize,
              percent: Math.round((processed / fileSize) * 100),
            });
            if (processed === fileSize) {
              this._emit(IPC_EVENTS.FILE_RECEIVED, {
                sender_id: senderId,
                file_id: fileId,
                file_name: fileName,
                saved_path: `downloads/${fileId.slice(0, 8)}_${fileName}`,
                sha256: crypto.createHash("sha256").update(fileName).digest("hex"),
                file_size: fileSize,
                encrypted,
              });
            }
          }, idx * stepDelay);
        });
        return { triggered: true, event: IPC_EVENTS.FILE_RECEIVED, file_id: fileId };
      }
      case "connection_error": {
        const envelope = this._emit(IPC_EVENTS.ERROR, {
          code: options.code || "MOCK_NETWORK_WARNING",
          detail: options.detail || "Simulated packet timeout or authentication check warning.",
          fatal: Boolean(options.fatal),
        });
        return { triggered: true, event: envelope.event };
      }
      default:
        return { triggered: false, reason: `Unknown mock scenario: ${String(scenario)}` };
    }
  }
}

module.exports = {
  MOCK_HANDSHAKE_PROFILES,
  MOCK_SERVER_FINGERPRINT,
  MockIpcBridge,
};
