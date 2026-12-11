"use strict";

/**
 * Renderer UI controller.
 * Contains zero cryptography or socket logic; communicates exclusively via
 * window.cryptologyBridge (exposed by preload.js) and updates window.ChatStore.
 */
(function () {
  const { createChatStore } = window.ChatStore;
  const store = createChatStore({
    host: "127.0.0.1",
    port: 5050,
    client_id: "client-a",
    mode: "secure",
    algorithm: "ml-kem-768",
  });

  // Fallback browser-only mock shim if index.html is previewed outside Electron
  const bridge = window.cryptologyBridge || createBrowserPreviewShim();

  const els = {
    conversationList: document.getElementById("conversation-list"),
    conversationSearch: document.getElementById("conversation-search"),
    connectionBar: document.getElementById("sidebar-connection-bar"),
    connectionIdentity: document.getElementById("connection-identity"),
    connectionSummary: document.getElementById("connection-summary"),
    activeChatAvatar: document.getElementById("active-chat-avatar"),
    activeChatTitle: document.getElementById("active-chat-title"),
    activeChatSubtitle: document.getElementById("active-chat-subtitle"),
    securityBadge: document.getElementById("chat-security-badge"),
    toastBanner: document.getElementById("toast-banner"),
    chatMessages: document.getElementById("chat-messages"),
    composerForm: document.getElementById("chat-composer-form"),
    messageInput: document.getElementById("message-input"),
    btnAttachPdf: document.getElementById("btn-attach-pdf"),
    btnOpenSettings: document.getElementById("btn-open-settings"),
    btnHeaderSettings: document.getElementById("btn-header-settings"),
    btnCloseSettings: document.getElementById("btn-close-settings"),
    btnDisconnect: document.getElementById("btn-disconnect"),
    btnMockIncomingMsg: document.getElementById("btn-mock-incoming-msg"),
    btnMockIncomingPdf: document.getElementById("btn-mock-incoming-pdf"),
    settingsModal: document.getElementById("settings-modal"),
    settingsForm: document.getElementById("connection-settings-form"),
    inputHost: document.getElementById("input-host"),
    inputPort: document.getElementById("input-port"),
    selectClientId: document.getElementById("select-client-id"),
    selectMode: document.getElementById("select-mode"),
    selectAlgorithm: document.getElementById("select-algorithm"),
    inputFingerprint: document.getElementById("input-fingerprint"),
  };

  function createBrowserPreviewShim() {
    const listeners = new Set();
    let connected = false;
    let activeCfg = null;
    const emit = (event, payload) => {
      const env = { event, timestamp_utc: new Date().toISOString(), payload };
      listeners.forEach((fn) => fn(env));
    };
    return {
      async connect(opts) {
        connected = true;
        activeCfg = opts;
        emit("connected", {
          client_id: opts.client_id,
          mode: opts.mode,
          algorithm: opts.mode === "secure" ? opts.algorithm : null,
          server_fingerprint: opts.mode === "secure" ? "9f86d081884c7d65" : null,
          metrics:
            opts.mode === "secure"
              ? { key_generation_ms: 0.2, key_exchange_ms: 2.8, network_bytes: 2707 }
              : null,
        });
        emit("status", {
          connected: true,
          client_id: opts.client_id,
          mode: opts.mode,
          algorithm: opts.mode === "secure" ? opts.algorithm : null,
          session_established: opts.mode === "secure",
        });
        return { accepted: true };
      },
      async disconnect() {
        connected = false;
        emit("status", { connected: false, client_id: activeCfg?.client_id || null, session_established: false });
        return { accepted: true };
      },
      async sendMessage(text) {
        if (!connected) {
          emit("error", { code: "NOT_CONNECTED", detail: "Önce sunucuya bağlanın." });
          return { accepted: false };
        }
        const id = `preview-${Date.now()}`;
        setTimeout(() => emit("ack", { message_id: id, ack_stage: "server_received" }), 40);
        setTimeout(() => emit("ack", { message_id: id, ack_stage: "receiver_delivered" }), 140);
        return { accepted: true, message_id: id };
      },
      async pickPdfFile() {
        return { canceled: false, filePath: "C:\\lab\\ornek_rapor.pdf" };
      },
      async sendFile(filePath) {
        if (!connected) {
          emit("error", { code: "NOT_CONNECTED", detail: "Önce sunucuya bağlanın." });
          return { accepted: false };
        }
        const id = `file-${Date.now()}`;
        const name = filePath.split(/[\\/]/).pop();
        setTimeout(() => emit("ack", { message_id: id, ack_stage: "receiver_delivered" }), 120);
        return { accepted: true, file_id: id, file_name: name };
      },
      async triggerMockScenario(scenario) {
        const peerId = activeCfg?.client_id === "client-b" ? "client-a" : "client-b";
        if (scenario === "incoming_message") {
          emit("message_received", {
            sender_id: peerId,
            message_id: `mock-in-${Date.now()}`,
            text: "Mock gelen mesaj: Kripto oturumu ve kanal doğrulaması başarılı.",
            encrypted: activeCfg?.mode !== "insecure",
          });
        } else if (scenario === "incoming_pdf") {
          emit("file_received", {
            sender_id: peerId,
            file_id: `mock-pdf-${Date.now()}`,
            file_name: "kriptoloji_deney_sonucu.pdf",
            saved_path: "downloads/kriptoloji_deney_sonucu.pdf",
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            file_size: 18432,
            encrypted: activeCfg?.mode !== "insecure",
          });
        }
      },
      onEvent(fn) {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    };
  }

  function syncModeSelectState() {
    const isInsecure = els.selectMode.value === "insecure";
    els.selectAlgorithm.disabled = isInsecure;
  }

  function openSettingsModal() {
    const { settings } = store.getState();
    els.inputHost.value = settings.host;
    els.inputPort.value = String(settings.port);
    els.selectClientId.value = settings.client_id;
    els.selectMode.value = settings.mode;
    if (settings.algorithm) {
      els.selectAlgorithm.value = settings.algorithm;
    }
    els.inputFingerprint.value = settings.pinned_fingerprint || "";
    syncModeSelectState();
    els.settingsModal.classList.remove("hidden");
  }

  function closeSettingsModal() {
    els.settingsModal.classList.add("hidden");
  }

  function renderConnectionHeader(state) {
    const { connection, settings } = state;
    els.connectionIdentity.textContent = settings.client_id;
    els.connectionBar.classList.remove("status-connected", "status-insecure", "status-disconnected");

    if (!connection.connected) {
      els.connectionBar.classList.add("status-disconnected");
      els.connectionSummary.textContent = "Bağlı değil · Ayarları açın";
      els.securityBadge.className = "security-pill pill-neutral";
      els.securityBadge.textContent = "Çevrimdışı";
      return;
    }

    if (connection.mode === "secure") {
      els.connectionBar.classList.add("status-connected");
      const algLabel = (connection.algorithm || "rsa-oaep").toUpperCase();
      els.connectionSummary.textContent = `${settings.host}:${settings.port} · ${algLabel}`;
      els.securityBadge.className = "security-pill pill-secure";
      els.securityBadge.textContent = `AES-128-GCM · ${algLabel}`;
    } else {
      els.connectionBar.classList.add("status-insecure");
      els.connectionSummary.textContent = `${settings.host}:${settings.port} · Güvensiz Lab`;
      els.securityBadge.className = "security-pill pill-insecure";
      els.securityBadge.textContent = "Plaintext (Güvensiz)";
    }
  }

  function renderConversationList(state) {
    const visible = store.getVisibleConversations();
    els.conversationList.textContent = "";

    visible.forEach((conv) => {
      const li = document.createElement("li");
      li.className = `conversation-item${conv.id === state.activeConversationId ? " active" : ""}`;
      li.dataset.chatId = conv.id;

      const avatar = document.createElement("div");
      avatar.className = `avatar ${conv.avatarClass}`;
      avatar.textContent = conv.initials;

      const meta = document.createElement("div");
      meta.className = "conversation-meta";

      const topRow = document.createElement("div");
      topRow.className = "conversation-top-row";

      const title = document.createElement("span");
      title.className = "conversation-title";
      title.textContent = conv.title;

      const lastMessage = conv.messages.at(-1);
      const time = document.createElement("span");
      time.className = "conversation-time";
      time.textContent = lastMessage ? lastMessage.time : "";

      topRow.append(title, time);

      const bottomRow = document.createElement("div");
      bottomRow.className = "conversation-bottom-row";

      const preview = document.createElement("span");
      preview.className = "conversation-preview";
      preview.textContent = lastMessage ? lastMessage.text : "Henüz mesaj yok";
      bottomRow.appendChild(preview);

      if (conv.unreadCount > 0) {
        const badge = document.createElement("span");
        badge.className = "unread-badge";
        badge.textContent = String(conv.unreadCount);
        bottomRow.appendChild(badge);
      }

      meta.append(topRow, bottomRow);
      li.append(avatar, meta);
      li.addEventListener("click", () => {
        store.selectConversation(conv.id);
        renderAll();
      });

      els.conversationList.appendChild(li);
    });
  }

  function renderChatTimeline(state) {
    const activeConv = state.conversations[state.activeConversationId];
    els.activeChatAvatar.className = `avatar ${activeConv.avatarClass}`;
    els.activeChatAvatar.textContent = activeConv.initials;
    els.activeChatTitle.textContent = activeConv.title;

    if (state.activeConversationId === "system") {
      els.activeChatSubtitle.textContent = "Salt-okunur bağlantı ve oturum bildirimleri";
      els.messageInput.disabled = true;
      els.btnAttachPdf.disabled = true;
      els.messageInput.placeholder = "Bu kanal sistem bildirimleri içindir";
    } else {
      els.activeChatSubtitle.textContent = state.connection.connected
        ? `Relay bağlı (${state.settings.host}:${state.settings.port})`
        : "Mesaj göndermek için bağlantı kurun";
      els.messageInput.disabled = false;
      els.btnAttachPdf.disabled = false;
      els.messageInput.placeholder = "Mesaj yazın...";
    }

    if (state.lastError) {
      els.toastBanner.textContent = state.lastError;
      els.toastBanner.classList.remove("hidden");
    } else {
      els.toastBanner.classList.add("hidden");
    }

    els.chatMessages.textContent = "";
    const divider = document.createElement("div");
    divider.className = "date-divider";
    const dividerSpan = document.createElement("span");
    dividerSpan.textContent = "Bugün";
    divider.appendChild(dividerSpan);
    els.chatMessages.appendChild(divider);

    activeConv.messages.forEach((msg) => {
      const row = document.createElement("div");
      row.className = `message-row ${msg.kind}`;

      const bubble = document.createElement("div");
      bubble.className = "message-bubble";

      if (msg.file) {
        const card = document.createElement("div");
        card.className = "file-card";
        const cardTitle = document.createElement("div");
        cardTitle.className = "file-card-title";
        cardTitle.textContent = `PDF: ${msg.file.file_name}`;
        const cardSub = document.createElement("div");
        cardSub.className = "file-card-sub";
        cardSub.textContent = msg.file.sha256
          ? `SHA-256: ${msg.file.sha256.slice(0, 16)}...`
          : "Parçalı PDF aktarımı";
        card.append(cardTitle, cardSub);
        bubble.appendChild(card);
      }

      const textNode = document.createElement("div");
      textNode.textContent = msg.text;
      bubble.appendChild(textNode);

      if (msg.kind !== "system") {
        const footer = document.createElement("div");
        footer.className = "message-footer";
        const timeEl = document.createElement("span");
        timeEl.textContent = msg.time;
        footer.appendChild(timeEl);

        if (msg.kind === "outgoing") {
          const ticks = document.createElement("span");
          const isDelivered = msg.deliveryStage === "receiver_delivered";
          const isServerAck = msg.deliveryStage === "server_received";
          ticks.className = `delivery-ticks${isDelivered ? " delivered" : ""}`;
          ticks.textContent = isDelivered ? "✓✓" : isServerAck ? "✓" : "·";
          footer.appendChild(ticks);
        }
        bubble.appendChild(footer);
      }

      row.appendChild(bubble);
      els.chatMessages.appendChild(row);
    });

    els.chatMessages.scrollTop = els.chatMessages.scrollHeight;
  }

  function renderAll() {
    const state = store.getState();
    renderConnectionHeader(state);
    renderConversationList(state);
    renderChatTimeline(state);
  }

  // Subscribe to IPC events from MockIpcBridge / Python bridge
  bridge.onEvent((envelope) => {
    store.applyIpcEvent(envelope);
    renderAll();
  });

  // Event listeners
  els.selectMode.addEventListener("change", syncModeSelectState);
  els.btnOpenSettings.addEventListener("click", openSettingsModal);
  els.btnHeaderSettings.addEventListener("click", openSettingsModal);
  els.btnCloseSettings.addEventListener("click", closeSettingsModal);

  els.conversationSearch.addEventListener("input", (event) => {
    store.setSearchQuery(event.target.value);
    renderConversationList(store.getState());
  });

  els.settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    store.clearError();
    const candidate = {
      host: els.inputHost.value,
      port: Number(els.inputPort.value),
      client_id: els.selectClientId.value,
      mode: els.selectMode.value,
      algorithm: els.selectAlgorithm.value,
      pinned_fingerprint: els.inputFingerprint.value,
    };

    const { settings, needsReconnect } = store.prepareSettingsUpdate(candidate);
    if (needsReconnect) {
      await bridge.disconnect();
    }

    const connectPayload = {
      host: settings.host,
      port: settings.port,
      client_id: settings.client_id,
      mode: settings.mode,
      ...(settings.mode === "secure" ? { algorithm: settings.algorithm } : {}),
      ...(settings.pinned_fingerprint ? { pinned_fingerprint: settings.pinned_fingerprint } : {}),
    };

    const res = await bridge.connect(connectPayload);
    if (res && res.accepted !== false) {
      closeSettingsModal();
    }
    renderAll();
  });

  els.btnDisconnect.addEventListener("click", async () => {
    await bridge.disconnect();
    closeSettingsModal();
    renderAll();
  });

  els.composerForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = els.messageInput.value.trim();
    if (!text) {
      return;
    }
    store.clearError();
    const current = store.getState();
    const res = await bridge.sendMessage(text);
    if (res && res.accepted && res.message_id) {
      store.recordOutgoingMessage(
        res.message_id,
        text,
        current.connection.mode === "secure"
      );
      els.messageInput.value = "";
    }
    renderAll();
  });

  els.btnAttachPdf.addEventListener("click", async () => {
    store.clearError();
    const picked = await bridge.pickPdfFile();
    if (!picked || picked.canceled || !picked.filePath) {
      return;
    }
    const current = store.getState();
    const res = await bridge.sendFile(picked.filePath);
    if (res && res.accepted && res.file_id) {
      store.recordOutgoingFile(
        res.file_id,
        res.file_name || "document.pdf",
        current.connection.mode === "secure"
      );
    }
    renderAll();
  });

  els.btnMockIncomingMsg.addEventListener("click", async () => {
    await bridge.triggerMockScenario("incoming_message");
  });

  els.btnMockIncomingPdf.addEventListener("click", async () => {
    await bridge.triggerMockScenario("incoming_pdf");
  });

  // Initial render with settings modal visible for Day 4 connection setup
  syncModeSelectState();
  renderAll();
})();
