(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(require("./lab-tools"));
  } else {
    root.ChatStore = factory(root.LabTools);
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (LabTools) {
  "use strict";

  const sanitizePayload =
    LabTools && typeof LabTools.sanitizeInspectorValue === "function"
      ? LabTools.sanitizeInspectorValue
      : (val) => val;

  const MAX_INSPECTOR_EVENTS = 300;
  let localSeq = 1;

  function peerInfoFor(clientId) {
    const isClientA = clientId !== "client-b";
    return {
      peerId: isClientA ? "client-b" : "client-a",
      title: isClientA ? "Client B" : "Client A",
      initials: isClientA ? "CB" : "CA",
    };
  }

  function formatTimeHHMM(isoString) {
    const date = isoString ? new Date(isoString) : new Date();
    if (Number.isNaN(date.getTime())) {
      return "--:--";
    }
    const hh = String(date.getHours()).padStart(2, "0");
    const mm = String(date.getMinutes()).padStart(2, "0");
    return `${hh}:${mm}`;
  }

  function formatBytes(byteCount) {
    const n = Number(byteCount);
    if (!Number.isFinite(n) || n < 0) {
      return "0 B";
    }
    if (n < 1024) {
      return `${n} B`;
    }
    if (n < 1024 * 1024) {
      return `${(n / 1024).toFixed(1)} KB`;
    }
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function normalizeSettings(raw = {}) {
    const mode = raw.mode === "insecure" ? "insecure" : "secure";
    return {
      host: String(raw.host || "127.0.0.1").trim(),
      port: Number(raw.port || 5050),
      client_id: raw.client_id === "client-b" ? "client-b" : "client-a",
      mode,
      algorithm: mode === "secure" ? String(raw.algorithm || "ml-kem-768") : null,
      pinned_fingerprint: raw.pinned_fingerprint ? String(raw.pinned_fingerprint).trim() : "",
    };
  }

  function shouldReconnect(previousSettings, nextSettings, isCurrentlyConnected) {
    if (!isCurrentlyConnected || !previousSettings) {
      return false;
    }
    const prev = normalizeSettings(previousSettings);
    const next = normalizeSettings(nextSettings);
    return (
      prev.host !== next.host ||
      prev.port !== next.port ||
      prev.client_id !== next.client_id ||
      prev.mode !== next.mode ||
      prev.algorithm !== next.algorithm ||
      prev.pinned_fingerprint !== next.pinned_fingerprint
    );
  }

  function createChatStore(initialSettings = {}) {
    let settings = normalizeSettings(initialSettings);
    let activeConversationId = "peer";
    let searchQuery = "";
    let lastError = null;

    let connection = {
      connected: false,
      online: false,
      connecting: false,
      reconnecting: false,
      client_id: settings.client_id,
      mode: settings.mode,
      algorithm: settings.algorithm,
      server_fingerprint: null,
      session_established: false,
      peer_online: false,
      peer_last_seen: null,
      metrics: null,
    };

    let benchmark = {
      running: false,
      lastResult: null,
      lastUpdatedUtc: null,
      error: null,
    };

    let aesTest = {
      running: false,
      lastResult: null,
      lastUpdatedUtc: null,
      error: null,
    };

    let connectionTest = {
      running: false,
      lastProbe: null,
      lastCheckedUtc: null,
    };

    const inspectorEvents = [];

    const peer = peerInfoFor(settings.client_id);
    const nowIso = new Date().toISOString();

    const conversations = {
      peer: {
        id: "peer",
        title: peer.title,
        initials: peer.initials,
        avatarClass: "avatar-peer",
        unreadCount: 0,
        messages: [
          {
            id: "seed-1",
            kind: "system",
            text: "Mock arayüz hazır. Bağlantı Ayarları'ndan oturumu başlatabilir veya sol alttan olay simüle edebilirsiniz.",
            time: formatTimeHHMM(nowIso),
          },
          {
            id: "seed-2",
            kind: "incoming",
            sender_id: peer.peerId,
            text: "Selam! AWS EC2 relay testi için hazır olduğunda mesaj veya PDF gönderebilirsin.",
            encrypted: true,
            time: formatTimeHHMM(nowIso),
          },
        ],
      },
      system: {
        id: "system",
        title: "Lab Oturum Günlüğü",
        initials: "SL",
        avatarClass: "avatar-system",
        unreadCount: 0,
        messages: [
          {
            id: "sys-seed-1",
            kind: "system",
            text: "Oturum durum geçişleri, el sıkışma özetleri ve bağlantı bildirimleri bu kanalda tutulur.",
            time: formatTimeHHMM(nowIso),
          },
        ],
      },
    };

    function appendSystemLog(text, timestampIso) {
      conversations.system.messages.push({
        id: `sys-${Date.now()}-${localSeq++}`,
        kind: "system",
        text,
        time: formatTimeHHMM(timestampIso),
      });
      if (activeConversationId !== "system") {
        conversations.system.unreadCount += 1;
      }
    }

    function refreshPeerLabels(clientId) {
      const info = peerInfoFor(clientId);
      conversations.peer.title = info.title;
      conversations.peer.initials = info.initials;
    }

    function failInFlightOutgoingMessages() {
      for (const msg of conversations.peer.messages) {
        if (msg.kind === "outgoing" && msg.deliveryStage === "sending") {
          msg.deliveryStage = "failed";
        }
      }
    }

    function bindOrFindOutgoingForAck(messageId) {
      for (let i = conversations.peer.messages.length - 1; i >= 0; i -= 1) {
        const msg = conversations.peer.messages[i];
        if (msg.kind === "outgoing" && msg.id === messageId) {
          return msg;
        }
      }
      // Correlate async Python bridge ACK with the oldest unbound in-flight outgoing entry
      for (let i = 0; i < conversations.peer.messages.length; i += 1) {
        const msg = conversations.peer.messages[i];
        if (msg.kind === "outgoing" && !msg.hasServerId && msg.deliveryStage === "sending") {
          msg.id = messageId;
          msg.hasServerId = true;
          return msg;
        }
      }
      return null;
    }

    function summarizeInspectorEvent(eventName, payload) {
      switch (eventName) {
        case "connected":
          return `${payload.client_id || "client"} bağlandı (${payload.mode || "secure"}${
            payload.algorithm ? ` · ${payload.algorithm}` : ""
          })`;
        case "status":
          return payload.connected
            ? `Durum: Çevrimiçi (${payload.client_id || ""})`
            : "Durum: Çevrimdışı";
        case "message_received":
          return `${payload.sender_id || "peer"} -> metin alındı (${
            payload.encrypted ? "şifreli" : "plaintext"
          })`;
        case "file_progress":
          return `PDF ${payload.direction === "send" ? "gönderimi" : "alımı"}: %${Math.round(
            Number(payload.percent || 0)
          )} (${payload.file_name || "pdf"})`;
        case "file_received":
          return `PDF alındı & SHA-256 doğrulandı: ${payload.file_name || "pdf"}`;
        case "ack":
          return payload.ack_stage === "receiver_delivered"
            ? `ACK: Alıcı doğrulaması (${payload.receiver_id || "peer"})`
            : "ACK: Sunucu alımı";
        case "benchmark_result": {
          const count = Array.isArray(payload.results) ? payload.results.length : 0;
          return `Benchmark tamamlandı (${count} yöntem${
            payload.simulated_mock ? " · mock" : ""
          })`;
        }
        case "aes_test_result":
          return `Manuel AES testi: ${payload.match ? "Eşleşti" : "Farklı"}`;
        case "error":
          return `Hata [${payload.code || "ERROR"}]: ${payload.detail || ""}`;
        default:
          return `Olay: ${eventName}`;
      }
    }

    function recordInspectorEvent(eventName, payload, ts, commandId) {
      const safePayload = sanitizePayload(payload || {});
      inspectorEvents.push({
        id: `insp-${localSeq++}`,
        event: String(eventName || "unknown"),
        timestamp_utc: ts || new Date().toISOString(),
        command_id: commandId || null,
        summary: summarizeInspectorEvent(eventName, safePayload),
        payload: safePayload,
      });
      if (inspectorEvents.length > MAX_INSPECTOR_EVENTS) {
        inspectorEvents.splice(0, inspectorEvents.length - MAX_INSPECTOR_EVENTS);
      }
    }

    return {
      getState() {
        return {
          settings: { ...settings },
          connection: { ...connection },
          benchmark: {
            ...benchmark,
            lastResult: benchmark.lastResult ? sanitizePayload(benchmark.lastResult) : null,
          },
          aesTest: {
            ...aesTest,
            lastResult: aesTest.lastResult ? sanitizePayload(aesTest.lastResult) : null,
          },
          connectionTest: {
            ...connectionTest,
            lastProbe: connectionTest.lastProbe ? { ...connectionTest.lastProbe } : null,
          },
          inspectorEvents: inspectorEvents.map((ev) => ({
            ...ev,
            payload: sanitizePayload(ev.payload),
          })),
          activeConversationId,
          searchQuery,
          lastError,
          conversations: {
            peer: {
              ...conversations.peer,
              messages: conversations.peer.messages.map((m) => ({
                ...m,
                ...(m.file ? { file: { ...m.file } } : {}),
              })),
            },
            system: {
              ...conversations.system,
              messages: conversations.system.messages.map((m) => ({ ...m })),
            },
          },
        };
      },

      setConnectingState(isConnecting, isReconnecting = false) {
        connection = {
          ...connection,
          connecting: Boolean(isConnecting),
          reconnecting: Boolean(isReconnecting),
        };
      },

      setBenchmarkRunning(running, error = null) {
        benchmark = {
          ...benchmark,
          running: Boolean(running),
          error: error || null,
        };
      },

      setAesTestRunning(running, error = null) {
        aesTest = {
          ...aesTest,
          running: Boolean(running),
          error: error || null,
        };
      },

      setConnectionTestState(running, probeResult = null) {
        connectionTest = {
          running: Boolean(running),
          lastProbe: probeResult !== null ? { ...probeResult } : connectionTest.lastProbe,
          lastCheckedUtc:
            probeResult && probeResult.checked_at_utc
              ? probeResult.checked_at_utc
              : connectionTest.lastCheckedUtc,
        };
      },

      clearInspectorEvents() {
        inspectorEvents.length = 0;
      },

      getInspectorEvents(eventFilter = "all") {
        const filterName = String(eventFilter || "all");
        const list =
          filterName === "all"
            ? inspectorEvents
            : inspectorEvents.filter((ev) => ev.event === filterName);
        return list.map((ev) => ({
          ...ev,
          payload: sanitizePayload(ev.payload),
        }));
      },

      setSearchQuery(query) {
        searchQuery = String(query || "").trim();
      },

      getVisibleConversations() {
        const needle = searchQuery.toLowerCase();
        return Object.values(conversations).filter((conv) => {
          if (!needle) {
            return true;
          }
          const lastMsg = conv.messages.at(-1);
          const preview = lastMsg ? lastMsg.text : "";
          return (
            conv.title.toLowerCase().includes(needle) ||
            preview.toLowerCase().includes(needle)
          );
        });
      },

      selectConversation(conversationId) {
        if (!conversations[conversationId]) {
          return;
        }
        activeConversationId = conversationId;
        conversations[conversationId].unreadCount = 0;
      },

      prepareSettingsUpdate(nextRawSettings) {
        const next = normalizeSettings(nextRawSettings);
        const needsReconnect = shouldReconnect(settings, next, connection.connected);
        settings = next;
        refreshPeerLabels(settings.client_id);
        return { settings: { ...settings }, needsReconnect };
      },

      recordOutgoingMessage(messageId, text, encrypted, commandId = null) {
        const hasServerId = Boolean(messageId);
        const entry = {
          id: messageId || `pending-msg-${localSeq++}`,
          hasServerId,
          commandId,
          kind: "outgoing",
          text,
          encrypted: Boolean(encrypted),
          deliveryStage: "sending",
          time: formatTimeHHMM(new Date().toISOString()),
        };
        conversations.peer.messages.push(entry);
        return entry;
      },

      recordOutgoingFile(fileId, fileName, encrypted, commandId = null) {
        const hasServerId = Boolean(fileId);
        const entry = {
          id: fileId || `pending-file-${localSeq++}`,
          hasServerId,
          commandId,
          kind: "outgoing",
          text: `PDF gönderildi: ${fileName}`,
          file: {
            file_id: fileId || null,
            file_name: fileName,
            percent: hasServerId ? 100 : 0,
          },
          encrypted: Boolean(encrypted),
          deliveryStage: "sending",
          time: formatTimeHHMM(new Date().toISOString()),
        };
        conversations.peer.messages.push(entry);
        return entry;
      },

      markCommandFailed(commandId) {
        if (!commandId) {
          return;
        }
        for (let i = conversations.peer.messages.length - 1; i >= 0; i -= 1) {
          const msg = conversations.peer.messages[i];
          if (msg.kind === "outgoing" && msg.commandId === commandId) {
            msg.deliveryStage = "failed";
            break;
          }
        }
      },

      clearError() {
        lastError = null;
      },

      applyIpcEvent(envelope) {
        if (!envelope || typeof envelope !== "object") {
          return;
        }
        const { event, payload = {}, timestamp_utc: ts, command_id: commandId } = envelope;
        recordInspectorEvent(event, payload, ts, commandId);

        switch (event) {
          case "connected": {
            lastError = null;
            refreshPeerLabels(payload.client_id || settings.client_id);
            connection = {
              ...connection,
              connected: true,
              online: true,
              connecting: false,
              reconnecting: false,
              client_id: payload.client_id || settings.client_id,
              mode: payload.mode || settings.mode,
              algorithm: payload.algorithm || null,
              server_fingerprint: payload.server_fingerprint || null,
              session_established: payload.mode === "secure",
              metrics: payload.metrics || null,
            };
            const modeDesc =
              connection.mode === "secure"
                ? `Güvenli mod (AES-128-GCM · ${connection.algorithm})`
                : "Güvensiz mod (Plaintext Lab)";
            conversations.peer.messages.push({
              id: `conn-${localSeq++}`,
              kind: "system",
              text: `Çevrimiçi: ${settings.host}:${settings.port} · ${modeDesc}`,
              time: formatTimeHHMM(ts),
            });
            const metricSummary = payload.metrics
              ? ` (${payload.metrics.key_exchange_ms} ms, ${payload.metrics.network_bytes} B)`
              : "";
            appendSystemLog(
              `[${connection.client_id}] Bağlandı -> ${modeDesc}${metricSummary}`,
              ts
            );
            break;
          }

          case "status": {
            const wasConnected = connection.connected;
            const nowConnected = Boolean(payload.connected);
            connection = {
              ...connection,
              connected: nowConnected,
              online: nowConnected,
              connecting: false,
              reconnecting: false,
              client_id: payload.client_id || settings.client_id,
              mode: payload.mode || settings.mode,
              algorithm: payload.algorithm || null,
              server_fingerprint: payload.server_fingerprint || null,
              session_established: Boolean(payload.session_established),
              peer_online: nowConnected ? connection.peer_online : false,
            };
            if (wasConnected && !nowConnected) {
              failInFlightOutgoingMessages();
              conversations.peer.messages.push({
                id: `disc-${localSeq++}`,
                kind: "system",
                text: "Çevrimdışı: Sunucu bağlantısı kapatıldı.",
                time: formatTimeHHMM(ts),
              });
              appendSystemLog("Bağlantı kapatıldı (çevrimdışı durumuna geçildi).", ts);
            }
            break;
          }

          case "message_received": {
            connection = {
              ...connection,
              peer_online: true,
              peer_last_seen: formatTimeHHMM(ts),
            };
            conversations.peer.messages.push({
              id: payload.message_id || `in-${localSeq++}`,
              kind: "incoming",
              sender_id: payload.sender_id,
              text: String(payload.text || ""),
              encrypted: Boolean(payload.encrypted),
              time: formatTimeHHMM(ts),
            });
            if (activeConversationId !== "peer") {
              conversations.peer.unreadCount += 1;
            }
            break;
          }

          case "file_progress": {
            const fileId = payload.file_id;
            const direction = payload.direction === "send" ? "send" : "receive";
            const fileName = payload.file_name || "document.pdf";
            const bytesProcessed = Number(payload.bytes_processed || 0);
            const totalBytes = Number(payload.total_bytes || 0);
            const percent = Math.min(100, Math.max(0, Number(payload.percent || 0)));

            let target = null;
            for (let i = conversations.peer.messages.length - 1; i >= 0; i -= 1) {
              const m = conversations.peer.messages[i];
              if (m.file && m.file.file_id === fileId) {
                target = m;
                break;
              }
            }

            if (!target && direction === "send") {
              for (let i = 0; i < conversations.peer.messages.length; i += 1) {
                const m = conversations.peer.messages[i];
                if (m.kind === "outgoing" && m.file && !m.hasServerId) {
                  m.id = fileId;
                  m.hasServerId = true;
                  m.file.file_id = fileId;
                  target = m;
                  break;
                }
              }
            }

            if (!target) {
              target = {
                id: fileId || `file-prog-${localSeq++}`,
                hasServerId: Boolean(fileId),
                kind: direction === "send" ? "outgoing" : "incoming",
                text: "",
                file: {
                  file_id: fileId,
                  file_name: fileName,
                  bytes_processed: bytesProcessed,
                  total_bytes: totalBytes,
                  percent,
                },
                encrypted: connection.mode === "secure",
                ...(direction === "send" ? { deliveryStage: "sending" } : {}),
                time: formatTimeHHMM(ts),
              };
              conversations.peer.messages.push(target);
            } else {
              target.file.file_name = fileName;
              target.file.bytes_processed = bytesProcessed;
              target.file.total_bytes = totalBytes;
              target.file.percent = percent;
            }

            const progressText = `${formatBytes(bytesProcessed)} / ${formatBytes(totalBytes)} (%${Math.round(percent)})`;
            target.text =
              direction === "send"
                ? percent >= 100
                  ? `PDF gönderildi (${formatBytes(totalBytes)})`
                  : `PDF gönderiliyor: ${progressText}`
                : percent >= 100
                ? `PDF indirildi, bütünlük doğrulanıyor...`
                : `PDF alınıyor: ${progressText}`;
            break;
          }

          case "file_received": {
            connection = {
              ...connection,
              peer_online: true,
              peer_last_seen: formatTimeHHMM(ts),
            };
            const fileId = payload.file_id;
            let existing = null;
            if (fileId) {
              for (let i = conversations.peer.messages.length - 1; i >= 0; i -= 1) {
                const m = conversations.peer.messages[i];
                if (m.kind === "incoming" && m.file && m.file.file_id === fileId) {
                  existing = m;
                  break;
                }
              }
            }

            const fileInfo = {
              file_id: fileId,
              file_name: payload.file_name,
              saved_path: payload.saved_path,
              sha256: payload.sha256,
              file_size: payload.file_size,
              bytes_processed: payload.file_size,
              total_bytes: payload.file_size,
              percent: 100,
            };
            const summaryText = `PDF kaydedildi ve SHA-256 doğrulandı (${formatBytes(payload.file_size)})`;

            if (existing) {
              existing.sender_id = payload.sender_id;
              existing.text = summaryText;
              existing.file = fileInfo;
              existing.encrypted = Boolean(payload.encrypted);
              existing.time = formatTimeHHMM(ts);
            } else {
              conversations.peer.messages.push({
                id: fileId || `file-in-${localSeq++}`,
                kind: "incoming",
                sender_id: payload.sender_id,
                text: summaryText,
                file: fileInfo,
                encrypted: Boolean(payload.encrypted),
                time: formatTimeHHMM(ts),
              });
            }

            if (activeConversationId !== "peer") {
              conversations.peer.unreadCount += 1;
            }
            break;
          }

          case "ack": {
            const targetId = payload.message_id;
            const stage = payload.ack_stage || "server_received";
            if (stage === "receiver_delivered") {
              connection = {
                ...connection,
                peer_online: true,
                peer_last_seen: formatTimeHHMM(ts),
              };
            }
            const targetMsg = bindOrFindOutgoingForAck(targetId);
            if (targetMsg) {
              if (stage === "receiver_delivered" || targetMsg.deliveryStage !== "receiver_delivered") {
                targetMsg.deliveryStage = stage;
              }
            }
            break;
          }

          case "benchmark_result": {
            const safeResult = sanitizePayload(payload || {});
            benchmark = {
              running: false,
              lastResult: safeResult,
              lastUpdatedUtc: ts || new Date().toISOString(),
              error: null,
            };
            const rowCount = Array.isArray(safeResult.results) ? safeResult.results.length : 0;
            appendSystemLog(
              `Benchmark tamamlandı (${rowCount} yöntem${
                safeResult.simulated_mock ? " · mock" : ""
              }).`,
              ts
            );
            break;
          }

          case "aes_test_result": {
            const safeAes = sanitizePayload(payload || {});
            aesTest = {
              running: false,
              lastResult: safeAes,
              lastUpdatedUtc: ts || new Date().toISOString(),
              error: null,
            };
            appendSystemLog(
              `Manuel AES karşılaştırması: ${safeAes.match ? "EŞLEŞTİ" : "UYUMSUZ"} (manual=${safeAes.manual_ms} ms, lib=${safeAes.library_ms} ms).`,
              ts
            );
            break;
          }

          case "error": {
            lastError = `${payload.code || "ERROR"}: ${payload.detail || "Bilinmeyen hata"}`;
            connection = {
              ...connection,
              connecting: false,
              reconnecting: false,
            };
            if (benchmark.running) {
              benchmark = { ...benchmark, running: false, error: lastError };
            }
            if (aesTest.running) {
              aesTest = { ...aesTest, running: false, error: lastError };
            }
            if (commandId) {
              this.markCommandFailed(commandId);
            }
            if (payload.code === "NOT_CONNECTED") {
              failInFlightOutgoingMessages();
            }
            if (payload.fatal) {
              const wasOnline = connection.connected;
              connection = {
                ...connection,
                connected: false,
                online: false,
                session_established: false,
                peer_online: false,
              };
              failInFlightOutgoingMessages();
              if (wasOnline) {
                conversations.peer.messages.push({
                  id: `fatal-${localSeq++}`,
                  kind: "system",
                  text: `Bağlantı koptu (${payload.code || "FATAL"}): ${payload.detail || ""}`,
                  time: formatTimeHHMM(ts),
                });
              }
            }
            appendSystemLog(`Hata -> ${lastError}`, ts);
            break;
          }

          default:
            break;
        }
      },
    };
  }

  return {
    createChatStore,
    formatBytes,
    formatTimeHHMM,
    normalizeSettings,
    peerInfoFor,
    shouldReconnect,
  };
});
