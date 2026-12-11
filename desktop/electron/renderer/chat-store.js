(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.ChatStore = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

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
      client_id: settings.client_id,
      mode: settings.mode,
      algorithm: settings.algorithm,
      server_fingerprint: null,
      session_established: false,
      metrics: null,
    };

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
        id: `sys-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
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

    return {
      getState() {
        return {
          settings: { ...settings },
          connection: { ...connection },
          activeConversationId,
          searchQuery,
          lastError,
          conversations: {
            peer: {
              ...conversations.peer,
              messages: [...conversations.peer.messages],
            },
            system: {
              ...conversations.system,
              messages: [...conversations.system.messages],
            },
          },
        };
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

      recordOutgoingMessage(messageId, text, encrypted) {
        const entry = {
          id: messageId,
          kind: "outgoing",
          text,
          encrypted: Boolean(encrypted),
          deliveryStage: "sending",
          time: formatTimeHHMM(new Date().toISOString()),
        };
        conversations.peer.messages.push(entry);
        return entry;
      },

      recordOutgoingFile(fileId, fileName, encrypted) {
        const entry = {
          id: fileId,
          kind: "outgoing",
          text: `PDF gönderildi: ${fileName}`,
          file: {
            file_id: fileId,
            file_name: fileName,
            percent: 100,
          },
          encrypted: Boolean(encrypted),
          deliveryStage: "sending",
          time: formatTimeHHMM(new Date().toISOString()),
        };
        conversations.peer.messages.push(entry);
        return entry;
      },

      clearError() {
        lastError = null;
      },

      applyIpcEvent(envelope) {
        if (!envelope || typeof envelope !== "object") {
          return;
        }
        const { event, payload = {}, timestamp_utc: ts } = envelope;

        switch (event) {
          case "connected": {
            lastError = null;
            refreshPeerLabels(payload.client_id || settings.client_id);
            connection = {
              ...connection,
              connected: true,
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
              id: `conn-${Date.now()}`,
              kind: "system",
              text: `Oturum kuruldu: ${settings.host}:${settings.port} · ${modeDesc}`,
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
            connection = {
              ...connection,
              connected: Boolean(payload.connected),
              client_id: payload.client_id || settings.client_id,
              mode: payload.mode || settings.mode,
              algorithm: payload.algorithm || null,
              server_fingerprint: payload.server_fingerprint || null,
              session_established: Boolean(payload.session_established),
            };
            if (wasConnected && !connection.connected) {
              conversations.peer.messages.push({
                id: `disc-${Date.now()}`,
                kind: "system",
                text: "Sunucu bağlantısı kapatıldı.",
                time: formatTimeHHMM(ts),
              });
              appendSystemLog("Bağlantı kullanıcı veya yeniden bağlanma isteğiyle kapatıldı.", ts);
            }
            break;
          }

          case "message_received": {
            conversations.peer.messages.push({
              id: payload.message_id || `in-${Date.now()}`,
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

          case "file_received": {
            conversations.peer.messages.push({
              id: payload.file_id || `file-in-${Date.now()}`,
              kind: "incoming",
              sender_id: payload.sender_id,
              text: `PDF alındı ve SHA-256 doğrulandı (${payload.file_size} B)`,
              file: {
                file_id: payload.file_id,
                file_name: payload.file_name,
                saved_path: payload.saved_path,
                sha256: payload.sha256,
                file_size: payload.file_size,
              },
              encrypted: Boolean(payload.encrypted),
              time: formatTimeHHMM(ts),
            });
            if (activeConversationId !== "peer") {
              conversations.peer.unreadCount += 1;
            }
            break;
          }

          case "ack": {
            const targetId = payload.message_id;
            const stage = payload.ack_stage || "server_received";
            for (let i = conversations.peer.messages.length - 1; i >= 0; i -= 1) {
              const msg = conversations.peer.messages[i];
              if (msg.id === targetId && msg.kind === "outgoing") {
                if (stage === "receiver_delivered" || msg.deliveryStage !== "receiver_delivered") {
                  msg.deliveryStage = stage;
                }
                break;
              }
            }
            break;
          }

          case "error": {
            lastError = `${payload.code || "ERROR"}: ${payload.detail || "Bilinmeyen hata"}`;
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
    formatTimeHHMM,
    normalizeSettings,
    peerInfoFor,
    shouldReconnect,
  };
});
