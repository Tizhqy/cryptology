"use strict";

/**
 * Renderer UI controller.
 * Contains zero cryptography or socket logic; communicates exclusively via
 * window.cryptologyBridge (exposed by preload.js) and updates window.ChatStore.
 */
(function () {
  const { createChatStore } = window.ChatStore;
  const LabTools = window.LabTools;
  const SETTINGS_STORAGE_KEY = "cryptology.connectionSettings";
  const THEME_STORAGE_KEY = "cryptology.theme";
  const THEME_ICONS = { night: "🌙", tinted: "🌌", day: "☀️" };
  const THEME_SHORT_NAMES = { night: "Gece", tinted: "Tinted", day: "Gündüz" };

  function loadSavedSettings() {
    const defaults = {
      host: "",
      port: 5050,
      client_id: "client-a",
      mode: "secure",
      algorithm: "ml-kem-768",
      pinned_fingerprint: "",
    };
    try {
      const raw = window.localStorage
        ? window.localStorage.getItem(SETTINGS_STORAGE_KEY)
        : null;
      if (!raw) {
        return defaults;
      }
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") {
        return defaults;
      }
      return {
        host: typeof parsed.host === "string" ? parsed.host.trim() : "",
        port: Number(parsed.port || 5050),
        client_id: parsed.client_id === "client-b" ? "client-b" : "client-a",
        mode: parsed.mode === "insecure" ? "insecure" : "secure",
        algorithm:
          typeof parsed.algorithm === "string" && parsed.algorithm
            ? parsed.algorithm
            : "ml-kem-768",
        pinned_fingerprint:
          typeof parsed.pinned_fingerprint === "string"
            ? parsed.pinned_fingerprint.trim()
            : "",
      };
    } catch (_err) {
      return defaults;
    }
  }

  function saveSettings(settings) {
    try {
      if (!window.localStorage || !settings) {
        return;
      }
      window.localStorage.setItem(
        SETTINGS_STORAGE_KEY,
        JSON.stringify({
          host: settings.host || "",
          port: Number(settings.port || 5050),
          client_id: settings.client_id === "client-b" ? "client-b" : "client-a",
          mode: settings.mode === "insecure" ? "insecure" : "secure",
          algorithm: settings.algorithm || "ml-kem-768",
          pinned_fingerprint: settings.pinned_fingerprint || "",
        })
      );
    } catch (_err) {
      // Ignore storage errors
    }
  }

  const store = createChatStore(loadSavedSettings());

  const bridge = window.cryptologyBridge || createBrowserPreviewShim();
  let uiCmdSeq = 1;
  let activeBackendMode = "mock";
  let inspectorFilter = "all";
  let activeTheme = "night";
  let lastRenderedConvId = null;
  const seenMessageKeys = new Set();

  const els = {
    appShell: document.getElementById("app-shell"),
    sidebarBackdrop: document.getElementById("sidebar-backdrop"),
    btnToggleSidebar: document.getElementById("btn-toggle-sidebar"),
    btnThemeToggle: document.getElementById("btn-theme-toggle"),
    menuThemeLabel: document.getElementById("menu-theme-label"),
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
    toastText: document.getElementById("toast-text"),
    btnToastReconnect: document.getElementById("btn-toast-reconnect"),
    btnToastDismiss: document.getElementById("btn-toast-dismiss"),
    chatMessages: document.getElementById("chat-messages"),
    offlineNoticeBar: document.getElementById("offline-notice-bar"),
    btnOfflineReconnect: document.getElementById("btn-offline-reconnect"),
    btnOfflineConnect: document.getElementById("btn-offline-connect"),
    composerForm: document.getElementById("chat-composer-form"),
    messageInput: document.getElementById("message-input"),
    btnSendMessage: document.getElementById("btn-send-message"),
    btnAttachPdf: document.getElementById("btn-attach-pdf"),
    btnOpenSettings: document.getElementById("btn-open-settings"),
    btnHeaderSettings: document.getElementById("btn-header-settings"),
    btnToolsMenu: document.getElementById("btn-tools-menu"),
    toolsDropdown: document.getElementById("tools-dropdown"),
    btnCloseSettings: document.getElementById("btn-close-settings"),
    btnDisconnect: document.getElementById("btn-disconnect"),
    mockSimulatorFooter: document.getElementById("mock-simulator-footer"),
    btnMockIncomingMsg: document.getElementById("btn-mock-incoming-msg"),
    btnMockIncomingPdf: document.getElementById("btn-mock-incoming-pdf"),
    btnMockError: document.getElementById("btn-mock-error"),
    settingsModal: document.getElementById("settings-modal"),
    settingsForm: document.getElementById("connection-settings-form"),
    selectBackend: document.getElementById("select-backend"),
    inputHost: document.getElementById("input-host"),
    inputPort: document.getElementById("input-port"),
    selectClientId: document.getElementById("select-client-id"),
    selectMode: document.getElementById("select-mode"),
    selectAlgorithm: document.getElementById("select-algorithm"),
    inputFingerprint: document.getElementById("input-fingerprint"),
    benchmarkModal: document.getElementById("benchmark-modal"),
    btnCloseBenchmark: document.getElementById("btn-close-benchmark"),
    inputBenchIterations: document.getElementById("input-bench-iterations"),
    btnRunBenchmark: document.getElementById("btn-run-benchmark"),
    benchmarkSourceBadge: document.getElementById("benchmark-source-badge"),
    benchmarkStatusLine: document.getElementById("benchmark-status-line"),
    benchmarkTableBody: document.getElementById("benchmark-table-body"),
    benchmarkPathsInfo: document.getElementById("benchmark-paths-info"),
    btnExportBenchCsv: document.getElementById("btn-export-bench-csv"),
    btnExportBenchJson: document.getElementById("btn-export-bench-json"),
    benchmarkJsonPreview: document.getElementById("benchmark-json-preview"),
    inspectorModal: document.getElementById("inspector-modal"),
    btnCloseInspector: document.getElementById("btn-close-inspector"),
    selectInspectorFilter: document.getElementById("select-inspector-filter"),
    btnExportInspectorLogs: document.getElementById("btn-export-inspector-logs"),
    btnClearInspector: document.getElementById("btn-clear-inspector"),
    inspectorEventList: document.getElementById("inspector-event-list"),
    aesModal: document.getElementById("aes-modal"),
    btnCloseAes: document.getElementById("btn-close-aes"),
    aesTestForm: document.getElementById("aes-test-form"),
    inputAesPlaintext: document.getElementById("input-aes-plaintext"),
    inputAesKey: document.getElementById("input-aes-key"),
    aesErrorText: document.getElementById("aes-error-text"),
    btnAesNistVector: document.getElementById("btn-aes-nist-vector"),
    btnRunAesTest: document.getElementById("btn-run-aes-test"),
    aesResultCard: document.getElementById("aes-result-card"),
    aesMatchBadge: document.getElementById("aes-match-badge"),
    aesTimingText: document.getElementById("aes-timing-text"),
    aesManualHex: document.getElementById("aes-manual-hex"),
    aesMehmetRow: document.getElementById("aes-mehmet-row"),
    aesMehmetHex: document.getElementById("aes-mehmet-hex"),
    aesLibraryHex: document.getElementById("aes-library-hex"),
    conntestModal: document.getElementById("conntest-modal"),
    btnCloseConntest: document.getElementById("btn-close-conntest"),
    conntestSummaryGrid: document.getElementById("conntest-summary-grid"),
    conntestProbeResult: document.getElementById("conntest-probe-result"),
    btnConntestReconnect: document.getElementById("btn-conntest-reconnect"),
    btnRunConntest: document.getElementById("btn-run-conntest"),
  };

  function createBrowserPreviewShim() {
    const listeners = new Set();
    let connected = false;
    let activeCfg = null;
    const emit = (event, payload, commandId) => {
      const env = {
        event,
        timestamp_utc: new Date().toISOString(),
        payload,
        ...(commandId ? { command_id: commandId } : {}),
      };
      listeners.forEach((fn) => fn(env));
    };
    return {
      async sendCommand(command, payload = {}, id = `shim-${Date.now()}`) {
        if (command === "send_message") {
          if (!connected) {
            emit("error", { code: "NOT_CONNECTED", detail: "Önce sunucuya bağlanın." }, id);
            return { accepted: false };
          }
          const msgId = `preview-${Date.now()}`;
          setTimeout(() => emit("ack", { message_id: msgId, ack_stage: "server_received" }), 40);
          setTimeout(() => emit("ack", { message_id: msgId, ack_stage: "receiver_delivered" }), 140);
          return { accepted: true, message_id: msgId };
        }
        return { accepted: true };
      },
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
        emit("status", {
          connected: false,
          client_id: activeCfg?.client_id || null,
          session_established: false,
        });
        return { accepted: true };
      },
      async pickPdfFile() {
        return { canceled: false, filePath: "C:\\ornek.pdf" };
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
      async getStatus() {
        emit("status", {
          connected,
          client_id: activeCfg?.client_id || null,
          mode: activeCfg?.mode || null,
          algorithm: activeCfg?.mode === "secure" ? activeCfg?.algorithm : null,
          session_established: Boolean(connected && activeCfg?.mode === "secure"),
        });
        return { accepted: true };
      },
      async runBenchmark(opts = {}) {
        const algs = opts.algorithms || ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"];
        const iterations = opts.iterations || 10;
        const results = algs.map((alg) => ({
          method: alg,
          role: "client",
          sample_count: iterations,
          avg_key_generation_ms: 0.25,
          avg_key_exchange_ms: 3.5,
          min_key_exchange_ms: 2.9,
          max_key_exchange_ms: 4.1,
          avg_bytes_sent: 360,
          avg_bytes_received: 540,
          avg_network_bytes: 900,
          simulated_mock: true,
        }));
        emit("benchmark_result", {
          iterations,
          results,
          simulated_mock: true,
          raw_path: null,
          summary_csv_path: null,
          summary_json_path: null,
        });
        return { accepted: true, results };
      },
      async runAesTest() {
        const res = {
          manual_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
          library_hex: "69c4e0d86a7b0430d8cdb78070b4c55a",
          match: true,
          manual_ms: 0.35,
          library_ms: 0.02,
          simulated_mock: true,
        };
        emit("aes_test_result", res);
        return { accepted: true, result: res };
      },
      async saveExportFile(opts = {}) {
        return { canceled: false, filePath: opts.defaultName || "export.json" };
      },
      async testConnection(opts = {}) {
        return {
          reachable: true,
          host: opts.host || "127.0.0.1",
          port: Number(opts.port || 5050),
          rtt_ms: 1.2,
          error: null,
          checked_at_utc: new Date().toISOString(),
        };
      },
      async triggerMockScenario(scenario, options = {}) {
        const peerId = activeCfg?.client_id === "client-b" ? "client-a" : "client-b";
        if (scenario === "incoming_message") {
          emit("message_received", {
            sender_id: peerId,
            message_id: `mock-in-${Date.now()}`,
            text: "Örnek gelen mesaj (önizleme).",
            encrypted: activeCfg?.mode !== "insecure",
          });
        } else if (scenario === "incoming_pdf") {
          emit("file_received", {
            sender_id: peerId,
            file_id: `mock-pdf-${Date.now()}`,
            file_name: "ornek_belge.pdf",
            saved_path: "downloads/ornek_belge.pdf",
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            file_size: 18432,
            encrypted: activeCfg?.mode !== "insecure",
          });
        } else if (scenario === "connection_error") {
          connected = false;
          emit("error", {
            code: options.code || "CONNECTION_LOST",
            detail: options.detail || "Sunucu bağlantısı beklenmedik şekilde koptu.",
            fatal: true,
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

  function syncBackendToolbarVisibility() {
    if (els.mockSimulatorFooter) {
      if (activeBackendMode === "mock") {
        els.mockSimulatorFooter.classList.remove("hidden");
      } else {
        els.mockSimulatorFooter.classList.add("hidden");
      }
    }
  }

  function closeToolsDropdown() {
    if (els.toolsDropdown) {
      els.toolsDropdown.classList.add("hidden");
    }
    if (els.btnToolsMenu) {
      els.btnToolsMenu.setAttribute("aria-expanded", "false");
    }
  }

  function closeAllModals() {
    [
      els.settingsModal,
      els.benchmarkModal,
      els.inspectorModal,
      els.aesModal,
      els.conntestModal,
    ].forEach((modal) => {
      if (modal) {
        modal.classList.add("hidden");
      }
    });
    closeToolsDropdown();
  }

  function openSettingsModal() {
    closeAllModals();
    const { settings } = store.getState();
    if (els.selectBackend) {
      els.selectBackend.value = activeBackendMode;
    }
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

  function openBenchmarkModal() {
    closeAllModals();
    renderBenchmarkPanel(store.getState());
    if (els.benchmarkModal) {
      els.benchmarkModal.classList.remove("hidden");
    }
  }

  function openInspectorModal() {
    closeAllModals();
    renderInspectorPanel(store.getState());
    if (els.inspectorModal) {
      els.inspectorModal.classList.remove("hidden");
    }
  }

  function openAesModal() {
    closeAllModals();
    if (els.aesErrorText) {
      els.aesErrorText.classList.add("hidden");
    }
    renderAesPanel(store.getState());
    if (els.aesModal) {
      els.aesModal.classList.remove("hidden");
    }
  }

  function openConntestModal() {
    closeAllModals();
    renderConntestPanel(store.getState());
    if (els.conntestModal) {
      els.conntestModal.classList.remove("hidden");
    }
  }

  function formatDeliveryBadge(stage) {
    switch (stage) {
      case "receiver_delivered":
        return { text: "✓✓ İletildi", className: "delivery-ticks delivered" };
      case "server_received":
        return { text: "✓ Sunucuda", className: "delivery-ticks" };
      case "failed":
        return { text: "! İletilemedi", className: "delivery-ticks failed" };
      default:
        return { text: "⏳ Gönderiliyor", className: "delivery-ticks" };
    }
  }

  function renderConnectionHeader(state) {
    const { connection, settings } = state;
    els.connectionIdentity.textContent = settings.client_id;
    els.connectionBar.classList.remove(
      "status-connected",
      "status-insecure",
      "status-disconnected",
      "status-connecting"
    );

    if (connection.connecting) {
      els.connectionBar.classList.add("status-connecting");
      els.connectionSummary.textContent = connection.reconnecting
        ? `Yeniden bağlanılıyor -> ${settings.host}:${settings.port}...`
        : `Bağlanılıyor -> ${settings.host}:${settings.port}...`;
      els.securityBadge.className = "security-pill pill-insecure";
      els.securityBadge.textContent = connection.reconnecting
        ? "Yeniden Bağlanıyor..."
        : "Bağlanıyor...";
      return;
    }

    if (!connection.connected) {
      els.connectionBar.classList.add("status-disconnected");
      els.connectionSummary.textContent = "Çevrimdışı · Bağlantı bekleniyor";
      els.securityBadge.className = "security-pill pill-neutral";
      els.securityBadge.textContent = "Çevrimdışı";
      return;
    }

    if (connection.mode === "secure") {
      els.connectionBar.classList.add("status-connected");
      const algLabel = (connection.algorithm || "rsa-oaep").toUpperCase();
      els.connectionSummary.textContent = `Çevrimiçi · ${settings.host}:${settings.port} (${algLabel})`;
      els.securityBadge.className = "security-pill pill-secure";
      els.securityBadge.textContent = `AES-128-GCM · ${algLabel}`;
    } else {
      els.connectionBar.classList.add("status-insecure");
      els.connectionSummary.textContent = `Çevrimiçi · ${settings.host}:${settings.port} (Güvensiz)`;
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
        setSidebarOpen(false);
        renderAll();
      });

      els.conversationList.appendChild(li);
    });
  }

  function renderChatTimeline(state) {
    const activeConv = state.conversations[state.activeConversationId];
    const isSystemTab = state.activeConversationId === "system";
    const isOnline = state.connection.connected;

    els.activeChatAvatar.className = `avatar ${activeConv.avatarClass}`;
    els.activeChatAvatar.textContent = activeConv.initials;
    els.activeChatTitle.textContent = activeConv.title;

    if (isSystemTab) {
      els.activeChatSubtitle.textContent = "Salt-okunur bağlantı ve oturum bildirimleri";
    } else if (!isOnline) {
      els.activeChatSubtitle.textContent = "Çevrimdışı · Relay sunucusuna bağlı değil";
    } else if (state.connection.peer_online && state.connection.peer_last_seen) {
      els.activeChatSubtitle.textContent = `Çevrimiçi · Son etkinlik ${state.connection.peer_last_seen}`;
    } else {
      els.activeChatSubtitle.textContent = `Relay bağlı (${state.settings.host}:${state.settings.port})`;
    }

    if (!isOnline && !isSystemTab) {
      els.offlineNoticeBar.classList.remove("hidden");
    } else {
      els.offlineNoticeBar.classList.add("hidden");
    }

    const canCompose = isOnline && !isSystemTab;
    els.messageInput.disabled = !canCompose;
    els.btnSendMessage.disabled = !canCompose;
    els.btnAttachPdf.disabled = !canCompose;
    els.messageInput.placeholder = isSystemTab
      ? "Bu kanal sistem bildirimleri içindir"
      : isOnline
      ? "Mesaj yazın..."
      : "Mesaj göndermek için önce sunucuya bağlanın";

    if (state.lastError) {
      if (els.toastText) {
        els.toastText.textContent = state.lastError;
      } else {
        els.toastBanner.textContent = state.lastError;
      }
      els.toastBanner.classList.remove("hidden");
    } else {
      els.toastBanner.classList.add("hidden");
    }

    const isInitialOrSwitch = lastRenderedConvId !== activeConv.id;
    const prevScrollHeight = els.chatMessages.scrollHeight;
    const prevScrollTop = els.chatMessages.scrollTop;
    const prevClientHeight = els.chatMessages.clientHeight;
    const wasNearBottom = prevScrollHeight - prevScrollTop - prevClientHeight < 120;
    let hasNewMessage = false;

    els.chatMessages.textContent = "";
    if (!activeConv.messages.length) {
      const emptyBox = document.createElement("div");
      emptyBox.className = "chat-empty-state";
      const emptyTitle = document.createElement("div");
      emptyTitle.className = "chat-empty-title";
      emptyTitle.textContent = isSystemTab ? "Henüz oturum kaydı yok" : "Henüz mesaj yok";
      const emptyDesc = document.createElement("div");
      emptyDesc.className = "chat-empty-desc";
      emptyDesc.textContent = isSystemTab
        ? "Bağlantı, el sıkışma, benchmark ve manuel AES olayları burada listelenir."
        : "Bağlantı Ayarları'ndan (Ctrl+,) sunucuya bağlanarak mesaj veya PDF gönderebilirsiniz.";
      emptyBox.append(emptyTitle, emptyDesc);
      els.chatMessages.appendChild(emptyBox);
    } else {
      const divider = document.createElement("div");
      divider.className = "date-divider";
      const dividerSpan = document.createElement("span");
      dividerSpan.textContent = "Bugün";
      divider.appendChild(dividerSpan);
      els.chatMessages.appendChild(divider);
    }

    activeConv.messages.forEach((msg) => {
      const msgKey = `${activeConv.id}:${msg.id}`;
      const isNew = !isInitialOrSwitch && !seenMessageKeys.has(msgKey);
      if (isNew) {
        hasNewMessage = true;
      }
      seenMessageKeys.add(msgKey);

      const row = document.createElement("div");
      row.className = `message-row ${msg.kind}${isNew ? " message-animate-in" : ""}`;

      const bubble = document.createElement("div");
      bubble.className = "message-bubble";

      if (msg.file) {
        const card = document.createElement("div");
        card.className = "file-card";

        const headerRow = document.createElement("div");
        headerRow.className = "file-card-header";

        const cardTitle = document.createElement("div");
        cardTitle.className = "file-card-title";
        cardTitle.textContent = `PDF: ${msg.file.file_name}`;

        const pctValue = Math.min(100, Math.max(0, Math.round(Number(msg.file.percent ?? 100))));
        const pctLabel = document.createElement("span");
        pctLabel.className = "file-card-percent";
        pctLabel.textContent = `%${pctValue}`;
        headerRow.append(cardTitle, pctLabel);

        const track = document.createElement("div");
        track.className = "file-progress-track";
        const fill = document.createElement("div");
        fill.className = pctValue < 100 ? "file-progress-fill in-progress" : "file-progress-fill";
        fill.style.width = `${pctValue}%`;
        track.appendChild(fill);

        const cardSub = document.createElement("div");
        cardSub.className = "file-card-sub";
        cardSub.textContent = msg.file.sha256
          ? `SHA-256 ✓ ${msg.file.sha256.slice(0, 16)}...`
          : pctValue < 100
          ? "Parçalar aktarılıyor..."
          : "Parçalı PDF aktarımı tamamlandı";

        card.append(headerRow, track, cardSub);

        if (msg.file.saved_path) {
          const pathInfo = document.createElement("div");
          pathInfo.className = "file-card-path";
          pathInfo.textContent = `Kayıt: ${msg.file.saved_path}`;
          card.appendChild(pathInfo);

          if (typeof bridge.revealFile === "function") {
            const revealBtn = document.createElement("button");
            revealBtn.type = "button";
            revealBtn.className = "file-reveal-btn";
            revealBtn.textContent = "Klasörde Göster";
            revealBtn.addEventListener("click", async () => {
              const res = await bridge.revealFile(msg.file.saved_path);
              if (res && res.revealed === false && res.reason) {
                if (els.toastText) {
                  els.toastText.textContent = res.reason;
                } else {
                  els.toastBanner.textContent = res.reason;
                }
                els.toastBanner.classList.remove("hidden");
              }
            });
            card.appendChild(revealBtn);
          }
        }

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
          const badge = formatDeliveryBadge(msg.deliveryStage);
          const ticks = document.createElement("span");
          ticks.className = badge.className;
          ticks.textContent = badge.text;
          footer.appendChild(ticks);
        }
        bubble.appendChild(footer);
      }

      row.appendChild(bubble);
      els.chatMessages.appendChild(row);
    });

    lastRenderedConvId = activeConv.id;
    if (isInitialOrSwitch || hasNewMessage || wasNearBottom) {
      if (typeof els.chatMessages.scrollTo === "function") {
        els.chatMessages.scrollTo({
          top: els.chatMessages.scrollHeight,
          behavior: hasNewMessage && !isInitialOrSwitch ? "smooth" : "auto",
        });
      } else {
        els.chatMessages.scrollTop = els.chatMessages.scrollHeight;
      }
    }
  }

  function renderBenchmarkPanel(state) {
    if (!els.benchmarkModal) {
      return;
    }
    const bench = state.benchmark || {};
    const payload = bench.lastResult;
    const rows = LabTools.normalizeBenchmarkRows(payload);

    if (els.btnRunBenchmark) {
      els.btnRunBenchmark.disabled = Boolean(bench.running);
      els.btnRunBenchmark.textContent = bench.running
        ? "Ölçülüyor..."
        : "Benchmark Çalıştır";
    }

    if (bench.running) {
      els.benchmarkSourceBadge.className = "security-pill pill-insecure";
      els.benchmarkSourceBadge.textContent = "Çalışıyor";
      els.benchmarkStatusLine.textContent = "Her yöntem için bağımsız el sıkışma ölçümleri alınıyor...";
    } else if (bench.error) {
      els.benchmarkSourceBadge.className = "security-pill pill-insecure";
      els.benchmarkSourceBadge.textContent = "Hata";
      els.benchmarkStatusLine.textContent = bench.error;
    } else if (payload) {
      const isMock = Boolean(payload.simulated_mock);
      els.benchmarkSourceBadge.className = `security-pill ${
        isMock ? "pill-insecure" : "pill-secure"
      }`;
      els.benchmarkSourceBadge.textContent = isMock
        ? "Simüle Edilmiş (Mock)"
        : "Gerçek Python Ölçümü";
      els.benchmarkStatusLine.textContent = `${rows.length} yöntem · Son güncelleme: ${
        bench.lastUpdatedUtc || "-"
      }`;
    } else {
      els.benchmarkSourceBadge.className = "security-pill pill-neutral";
      els.benchmarkSourceBadge.textContent = "Henüz ölçüm yok";
      els.benchmarkStatusLine.textContent = "Ölçüm başlatmak için yukarıdaki butona basın.";
    }

    els.benchmarkTableBody.textContent = "";
    if (!rows.length) {
      const emptyTr = document.createElement("tr");
      const emptyTd = document.createElement("td");
      emptyTd.colSpan = 7;
      emptyTd.className = "lab-empty-cell";
      emptyTd.textContent = bench.running
        ? "Ölçümler bekleniyor..."
        : "Henüz benchmark verisi yok.";
      emptyTr.appendChild(emptyTd);
      els.benchmarkTableBody.appendChild(emptyTr);
    } else {
      rows.forEach((row) => {
        const tr = document.createElement("tr");
        const keygenLabel =
          row.avg_server_key_generation_ms !== null && row.avg_client_key_generation_ms !== null
            ? `${row.avg_server_key_generation_ms.toFixed(2)} / ${row.avg_client_key_generation_ms.toFixed(2)}`
            : row.avg_key_generation_ms.toFixed(3);
        const wireEst =
          row.avg_estimated_wireshark_bytes !== null
            ? String(Math.round(row.avg_estimated_wireshark_bytes))
            : `${Math.round(row.avg_network_bytes)} + ~324`;
        const cells = [
          row.method.toUpperCase(),
          `${row.sample_count} (${row.failed_attempts ?? 0})`,
          keygenLabel,
          row.avg_key_exchange_ms.toFixed(3),
          `${row.min_key_exchange_ms.toFixed(2)} / ${row.max_key_exchange_ms.toFixed(2)}`,
          String(Math.round(row.avg_network_bytes)),
          wireEst,
        ];
        cells.forEach((val) => {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        });
        els.benchmarkTableBody.appendChild(tr);
      });
    }

    const hasExportable = rows.length > 0;
    els.btnExportBenchCsv.disabled = !hasExportable;
    els.btnExportBenchJson.disabled = !hasExportable;

    if (payload) {
      const pathParts = [
        payload.summary_csv_path ? `CSV: ${payload.summary_csv_path}` : null,
        payload.summary_json_path ? `JSON: ${payload.summary_json_path}` : null,
      ].filter(Boolean);
      els.benchmarkPathsInfo.textContent = pathParts.length
        ? pathParts.join(" · ")
        : "Dışa aktarım için sağdaki butonları kullanın.";
      els.benchmarkJsonPreview.textContent = JSON.stringify(payload, null, 2);
      els.benchmarkJsonPreview.classList.remove("hidden");
    } else {
      els.benchmarkPathsInfo.textContent = "";
      els.benchmarkJsonPreview.classList.add("hidden");
    }
  }

  function renderInspectorPanel(state) {
    if (!els.inspectorModal) {
      return;
    }
    const events = store.getInspectorEvents(inspectorFilter).slice().reverse();
    els.inspectorEventList.textContent = "";

    if (!events.length) {
      const empty = document.createElement("div");
      empty.className = "lab-empty-cell";
      empty.textContent = "Seçili filtre için kayıtlı IPC olayı yok.";
      els.inspectorEventList.appendChild(empty);
      return;
    }

    events.forEach((entry) => {
      const card = document.createElement("div");
      card.className = "inspector-item";

      const head = document.createElement("div");
      head.className = "inspector-item-head";

      const badges = document.createElement("div");
      badges.className = "inspector-item-badges";

      const evBadge = document.createElement("span");
      evBadge.className = `security-pill ${
        entry.event === "error"
          ? "pill-insecure"
          : entry.event === "connected" || entry.event === "ack"
          ? "pill-secure"
          : "pill-neutral"
      }`;
      evBadge.textContent = entry.event;
      badges.appendChild(evBadge);

      if (entry.event === "ack" && entry.payload && entry.payload.ack_stage) {
        const ackBadge = document.createElement("span");
        ackBadge.className = "security-pill pill-neutral";
        ackBadge.textContent =
          entry.payload.ack_stage === "receiver_delivered"
            ? "Alıcı Doğrulaması"
            : "Sunucu Alımı";
        badges.appendChild(ackBadge);
      }

      if (entry.command_id) {
        const cmdBadge = document.createElement("span");
        cmdBadge.className = "lab-status-text";
        cmdBadge.textContent = `#${entry.command_id}`;
        badges.appendChild(cmdBadge);
      }

      const timeEl = document.createElement("span");
      timeEl.className = "inspector-time";
      timeEl.textContent = entry.timestamp_utc;

      head.append(badges, timeEl);

      const summary = document.createElement("div");
      summary.className = "inspector-summary";
      summary.textContent = entry.summary;

      const pre = document.createElement("pre");
      pre.className = "inspector-payload";
      pre.textContent = JSON.stringify(entry.payload, null, 2);

      card.append(head, summary, pre);
      els.inspectorEventList.appendChild(card);
    });
  }

  function renderAesPanel(state) {
    if (!els.aesModal) {
      return;
    }
    const aes = state.aesTest || {};
    if (els.btnRunAesTest) {
      els.btnRunAesTest.disabled = Boolean(aes.running);
      els.btnRunAesTest.textContent = aes.running
        ? "Çalışıyor..."
        : "Karşılaştırmayı Çalıştır";
    }
    if (aes.error && els.aesErrorText) {
      els.aesErrorText.textContent = aes.error;
      els.aesErrorText.classList.remove("hidden");
    }
    if (aes.lastResult) {
      els.aesResultCard.classList.remove("hidden");
      const matched = Boolean(aes.lastResult.match);
      els.aesMatchBadge.className = `security-pill ${
        matched ? "pill-secure" : "pill-insecure"
      }`;
      els.aesMatchBadge.textContent = matched ? "EŞLEŞTİ ✓" : "UYUMSUZ ✕";
      els.aesTimingText.textContent = `Manuel: ${aes.lastResult.manual_ms} ms · Kütüphane: ${aes.lastResult.library_ms} ms${
        aes.lastResult.simulated_mock ? " (mock)" : ""
      }`;
      els.aesManualHex.textContent = aes.lastResult.manual_hex || "";
      if (els.aesMehmetRow && els.aesMehmetHex) {
        if (aes.lastResult.mehmet_manual_hex) {
          els.aesMehmetHex.textContent = aes.lastResult.mehmet_manual_hex;
          els.aesMehmetRow.classList.remove("hidden");
        } else {
          els.aesMehmetRow.classList.add("hidden");
        }
      }
      els.aesLibraryHex.textContent = aes.lastResult.library_hex || "";
    }
  }

  function renderConntestPanel(state) {
    if (!els.conntestModal) {
      return;
    }
    const { connection, settings, connectionTest } = state;
    const metricsText = connection.metrics
      ? `${connection.metrics.key_exchange_ms} ms / ${connection.metrics.network_bytes} B`
      : "-";

    const items = [
      ["Arka Uç Köprüsü", activeBackendMode === "mock" ? "Mock Simülatör" : "Canlı Python Core"],
      ["Hedef Sunucu", `${settings.host}:${settings.port}`],
      ["İstemci / Mod", `${settings.client_id} · ${connection.mode || settings.mode}`],
      ["Algoritma", connection.algorithm || settings.algorithm || "plaintext"],
      [
        "Oturum Durumu",
        connection.connecting
          ? "Bağlanıyor..."
          : connection.connected
          ? "Çevrimiçi (Aktif)"
          : "Çevrimdışı",
      ],
      ["Sunucu Parmak İzi", connection.server_fingerprint || "-"],
      ["Son Handshake", metricsText],
      ["Kayıtlı Olay Sayısı", String((state.inspectorEvents || []).length)],
    ];

    els.conntestSummaryGrid.textContent = "";
    items.forEach(([label, val]) => {
      const box = document.createElement("div");
      box.className = "conntest-kv";
      const kEl = document.createElement("span");
      kEl.className = "conntest-k";
      kEl.textContent = label;
      const vEl = document.createElement("strong");
      vEl.className = "conntest-v";
      vEl.textContent = val;
      box.append(kEl, vEl);
      els.conntestSummaryGrid.appendChild(box);
    });

    if (els.btnRunConntest) {
      els.btnRunConntest.disabled = Boolean(connectionTest.running);
      els.btnRunConntest.textContent = connectionTest.running
        ? "Test Ediliyor..."
        : "TCP & Durum Testi Çalıştır";
    }

    els.conntestProbeResult.textContent = "";
    const statusBadge = document.createElement("span");
    const detailText = document.createElement("span");
    detailText.className = "lab-status-text";

    if (connectionTest.running) {
      statusBadge.className = "security-pill pill-insecure";
      statusBadge.textContent = "TCP Bağlantısı Test Ediliyor...";
      detailText.textContent = `${settings.host}:${settings.port} kontrol ediliyor.`;
    } else if (connectionTest.lastProbe) {
      const p = connectionTest.lastProbe;
      statusBadge.className = `security-pill ${p.reachable ? "pill-secure" : "pill-insecure"}`;
      statusBadge.textContent = p.reachable
        ? `Erişilebilir (${p.rtt_ms} ms)`
        : "Erişilemedi";
      detailText.textContent = p.reachable
        ? `${p.host}:${p.port} TCP portu yanıt verdi (${p.checked_at_utc}).`
        : `${p.host}:${p.port} -> ${p.error || "Bağlantı başarısız"}`;
    } else {
      statusBadge.className = "security-pill pill-neutral";
      statusBadge.textContent = "Hazır";
      detailText.textContent = "TCP erişim testi henüz çalıştırılmadı.";
    }
    els.conntestProbeResult.append(statusBadge, detailText);
  }

  function renderAll() {
    const state = store.getState();
    renderConnectionHeader(state);
    renderConversationList(state);
    renderChatTimeline(state);
    if (els.benchmarkModal && !els.benchmarkModal.classList.contains("hidden")) {
      renderBenchmarkPanel(state);
    }
    if (els.inspectorModal && !els.inspectorModal.classList.contains("hidden")) {
      renderInspectorPanel(state);
    }
    if (els.aesModal && !els.aesModal.classList.contains("hidden")) {
      renderAesPanel(state);
    }
    if (els.conntestModal && !els.conntestModal.classList.contains("hidden")) {
      renderConntestPanel(state);
    }
  }

  bridge.onEvent((envelope) => {
    store.applyIpcEvent(envelope);
    renderAll();
  });

  async function reconnectCurrentSession() {
    store.clearError();
    const state = store.getState();
    const { settings, connection } = state;
    store.setConnectingState(true, Boolean(connection.connected));
    renderAll();

    if (connection.connected) {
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
    if (res && res.accepted === false) {
      store.setConnectingState(false, false);
    }
    renderAll();
  }

  async function triggerSendPdfFlow() {
    const state = store.getState();
    if (!state.connection.connected) {
      openSettingsModal();
      return;
    }
    store.clearError();
    const picked = await bridge.pickPdfFile();
    if (!picked || picked.canceled || !picked.filePath) {
      return;
    }
    const cmdId = `ui-file-${uiCmdSeq++}`;
    const fileName = picked.filePath.split(/[\\/]/).pop() || "document.pdf";
    const entry = store.recordOutgoingFile(
      null,
      fileName,
      state.connection.mode === "secure",
      cmdId
    );
    renderAll();

    const res = bridge.sendCommand
      ? await bridge.sendCommand("send_file", { path: picked.filePath }, cmdId)
      : await bridge.sendFile(picked.filePath);

    if (res && res.accepted === false) {
      store.markCommandFailed(cmdId);
    } else if (res && res.file_id && !entry.hasServerId) {
      entry.id = res.file_id;
      entry.hasServerId = true;
    }
    renderAll();
  }

  async function exportInspectorLogs() {
    if (typeof bridge.saveExportFile !== "function") {
      return;
    }
    const state = store.getState();
    const jsonContent = LabTools.formatInspectorLogExport(
      state.inspectorEvents,
      state.connection,
      state.settings
    );
    const dateTag = new Date().toISOString().slice(0, 10);
    await bridge.saveExportFile({
      title: "Olay Günlüğünü Dışa Aktar",
      defaultName: `cryptology_events_${dateTag}.json`,
      content: jsonContent,
    });
  }

  async function runConnectionDiagnostics() {
    const { settings } = store.getState();
    store.setConnectionTestState(true, null);
    renderAll();

    if (typeof bridge.getStatus === "function") {
      await bridge.getStatus();
    }
    let probe = null;
    if (typeof bridge.testConnection === "function") {
      probe = await bridge.testConnection({ host: settings.host, port: settings.port });
    }
    store.setConnectionTestState(false, probe);
    renderAll();
  }

  async function runLabAction(action) {
    closeToolsDropdown();
    switch (action) {
      case "open_settings":
        openSettingsModal();
        break;
      case "open_benchmark":
        openBenchmarkModal();
        break;
      case "open_inspector":
        openInspectorModal();
        break;
      case "open_aes_test":
        openAesModal();
        break;
      case "open_connection_test":
        openConntestModal();
        await runConnectionDiagnostics();
        break;
      case "export_logs":
        await exportInspectorLogs();
        break;
      case "send_pdf":
        await triggerSendPdfFlow();
        break;
      case "reconnect":
        await reconnectCurrentSession();
        break;
      case "cycle_theme":
        cycleTheme();
        break;
      case "close_modal":
        closeAllModals();
        break;
      default:
        break;
    }
  }

  function setSidebarOpen(isOpen) {
    if (!els.appShell) {
      return;
    }
    if (isOpen) {
      els.appShell.classList.add("sidebar-open");
    } else {
      els.appShell.classList.remove("sidebar-open");
    }
  }

  function loadSavedTheme() {
    try {
      const raw = window.localStorage ? window.localStorage.getItem(THEME_STORAGE_KEY) : "night";
      return LabTools.normalizeTheme(raw);
    } catch (_err) {
      return "night";
    }
  }

  function applyTheme(themeName, persist = true) {
    activeTheme = LabTools.normalizeTheme(themeName);
    document.documentElement.setAttribute("data-theme", activeTheme);
    const label = LabTools.THEME_LABELS[activeTheme] || activeTheme;
    if (els.btnThemeToggle) {
      els.btnThemeToggle.textContent = THEME_ICONS[activeTheme] || "🌙";
      els.btnThemeToggle.title = `Tema: ${label} (Değiştirmek için tıklayın)`;
    }
    if (els.menuThemeLabel) {
      els.menuThemeLabel.textContent = THEME_SHORT_NAMES[activeTheme] || activeTheme;
    }
    if (persist) {
      try {
        if (window.localStorage) {
          window.localStorage.setItem(THEME_STORAGE_KEY, activeTheme);
        }
      } catch (_err) {
        // Ignore storage quota / privacy mode errors
      }
    }
  }

  function cycleTheme() {
    applyTheme(LabTools.resolveNextTheme(activeTheme), true);
  }

  if (els.btnThemeToggle) {
    els.btnThemeToggle.addEventListener("click", cycleTheme);
  }
  if (els.btnToggleSidebar) {
    els.btnToggleSidebar.addEventListener("click", () => {
      const currentlyOpen = Boolean(
        els.appShell && els.appShell.classList.contains("sidebar-open")
      );
      setSidebarOpen(!currentlyOpen);
    });
  }
  if (els.sidebarBackdrop) {
    els.sidebarBackdrop.addEventListener("click", () => setSidebarOpen(false));
  }

  [
    els.settingsModal,
    els.benchmarkModal,
    els.inspectorModal,
    els.aesModal,
    els.conntestModal,
  ].forEach((modalEl) => {
    if (modalEl) {
      modalEl.addEventListener("click", (event) => {
        if (event.target === modalEl) {
          closeAllModals();
        }
      });
    }
  });

  els.selectMode.addEventListener("change", syncModeSelectState);
  els.btnOpenSettings.addEventListener("click", openSettingsModal);
  els.btnHeaderSettings.addEventListener("click", openSettingsModal);
  els.btnOfflineConnect.addEventListener("click", openSettingsModal);
  if (els.btnOfflineReconnect) {
    els.btnOfflineReconnect.addEventListener("click", reconnectCurrentSession);
  }
  if (els.btnToastReconnect) {
    els.btnToastReconnect.addEventListener("click", reconnectCurrentSession);
  }
  if (els.btnToastDismiss) {
    els.btnToastDismiss.addEventListener("click", () => {
      store.clearError();
      renderAll();
    });
  }
  els.btnCloseSettings.addEventListener("click", closeSettingsModal);

  if (els.btnToolsMenu && els.toolsDropdown) {
    els.btnToolsMenu.addEventListener("click", (event) => {
      event.stopPropagation();
      const willOpen = els.toolsDropdown.classList.contains("hidden");
      if (willOpen) {
        els.toolsDropdown.classList.remove("hidden");
        els.btnToolsMenu.setAttribute("aria-expanded", "true");
      } else {
        closeToolsDropdown();
      }
    });

    els.toolsDropdown.querySelectorAll("[data-tool-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await runLabAction(btn.dataset.toolAction);
      });
    });

    document.addEventListener("click", (event) => {
      if (
        !els.toolsDropdown.classList.contains("hidden") &&
        !els.toolsDropdown.contains(event.target) &&
        event.target !== els.btnToolsMenu
      ) {
        closeToolsDropdown();
      }
    });
  }

  document.addEventListener("keydown", async (event) => {
    const action = LabTools.resolveShortcutAction(event);
    if (!action) {
      return;
    }
    event.preventDefault();
    await runLabAction(action);
  });

  if (els.btnCloseBenchmark) {
    els.btnCloseBenchmark.addEventListener("click", closeAllModals);
  }
  if (els.btnRunBenchmark) {
    els.btnRunBenchmark.addEventListener("click", async () => {
      const selectedAlgs = Array.from(
        document.querySelectorAll('input[name="bench-alg"]:checked')
      ).map((el) => el.value);
      if (!selectedAlgs.length) {
        store.setBenchmarkRunning(false, "En az bir anahtar değişimi algoritması seçin.");
        renderBenchmarkPanel(store.getState());
        return;
      }
      const iterations = Math.min(
        100,
        Math.max(1, Number(els.inputBenchIterations.value || 10))
      );
      store.setBenchmarkRunning(true, null);
      renderBenchmarkPanel(store.getState());

      const cmdId = `ui-bench-${uiCmdSeq++}`;
      const res = bridge.sendCommand
        ? await bridge.sendCommand(
            "run_benchmark",
            { algorithms: selectedAlgs, iterations },
            cmdId
          )
        : await bridge.runBenchmark({ algorithms: selectedAlgs, iterations });

      if (res && res.accepted === false) {
        store.setBenchmarkRunning(false, res.error?.detail || "Benchmark başlatılamadı.");
        renderBenchmarkPanel(store.getState());
      }
    });
  }

  if (els.btnExportBenchCsv) {
    els.btnExportBenchCsv.addEventListener("click", async () => {
      const payload = store.getState().benchmark.lastResult;
      if (!payload || typeof bridge.saveExportFile !== "function") {
        return;
      }
      await bridge.saveExportFile({
        title: "Benchmark CSV Dışa Aktar",
        defaultName: "benchmark_summary.csv",
        content: LabTools.formatBenchmarkCsv(payload),
      });
    });
  }

  if (els.btnExportBenchJson) {
    els.btnExportBenchJson.addEventListener("click", async () => {
      const payload = store.getState().benchmark.lastResult;
      if (!payload || typeof bridge.saveExportFile !== "function") {
        return;
      }
      await bridge.saveExportFile({
        title: "Benchmark JSON Dışa Aktar",
        defaultName: "benchmark_summary.json",
        content: JSON.stringify(payload, null, 2),
      });
    });
  }

  if (els.btnCloseInspector) {
    els.btnCloseInspector.addEventListener("click", closeAllModals);
  }
  if (els.selectInspectorFilter) {
    els.selectInspectorFilter.addEventListener("change", () => {
      inspectorFilter = els.selectInspectorFilter.value || "all";
      renderInspectorPanel(store.getState());
    });
  }
  if (els.btnClearInspector) {
    els.btnClearInspector.addEventListener("click", () => {
      store.clearInspectorEvents();
      renderInspectorPanel(store.getState());
    });
  }
  if (els.btnExportInspectorLogs) {
    els.btnExportInspectorLogs.addEventListener("click", exportInspectorLogs);
  }

  if (els.btnCloseAes) {
    els.btnCloseAes.addEventListener("click", closeAllModals);
  }
  if (els.btnAesNistVector) {
    els.btnAesNistVector.addEventListener("click", () => {
      els.inputAesPlaintext.value = "00112233445566778899aabbccddeeff";
      els.inputAesKey.value = "000102030405060708090a0b0c0d0e0f";
      els.aesErrorText.classList.add("hidden");
    });
  }
  if (els.aesTestForm) {
    els.aesTestForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const ptCheck = LabTools.validateHexBlock16(els.inputAesPlaintext.value);
      const keyCheck = LabTools.validateHexBlock16(els.inputAesKey.value);
      if (!ptCheck.valid || !keyCheck.valid) {
        els.aesErrorText.textContent = ptCheck.error || keyCheck.error;
        els.aesErrorText.classList.remove("hidden");
        return;
      }
      els.aesErrorText.classList.add("hidden");
      store.setAesTestRunning(true, null);
      renderAesPanel(store.getState());

      const cmdId = `ui-aes-${uiCmdSeq++}`;
      const payload = {
        plaintext_hex: ptCheck.normalized,
        key_hex: keyCheck.normalized,
      };
      const res = bridge.sendCommand
        ? await bridge.sendCommand("run_aes_test", payload, cmdId)
        : await bridge.runAesTest(payload);

      if (res && res.accepted === false) {
        store.setAesTestRunning(false, res.error?.detail || "Manuel AES testi başlatılamadı.");
        renderAesPanel(store.getState());
      }
    });
  }

  if (els.btnCloseConntest) {
    els.btnCloseConntest.addEventListener("click", closeAllModals);
  }
  if (els.btnRunConntest) {
    els.btnRunConntest.addEventListener("click", runConnectionDiagnostics);
  }
  if (els.btnConntestReconnect) {
    els.btnConntestReconnect.addEventListener("click", async () => {
      closeAllModals();
      await reconnectCurrentSession();
    });
  }

  els.conversationSearch.addEventListener("input", (event) => {
    store.setSearchQuery(event.target.value);
    renderConversationList(store.getState());
  });

  els.settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    store.clearError();

    const requestedBackend = els.selectBackend ? els.selectBackend.value : activeBackendMode;
    let backendChanged = false;
    if (requestedBackend !== activeBackendMode && typeof bridge.switchBackend === "function") {
      const switched = await bridge.switchBackend(requestedBackend);
      activeBackendMode = switched.backendMode || requestedBackend;
      backendChanged = true;
      syncBackendToolbarVisibility();
    }

    const candidate = {
      host: els.inputHost.value,
      port: Number(els.inputPort.value),
      client_id: els.selectClientId.value,
      mode: els.selectMode.value,
      algorithm: els.selectAlgorithm.value,
      pinned_fingerprint: els.inputFingerprint.value,
    };

    const { settings, needsReconnect } = store.prepareSettingsUpdate(candidate);
    saveSettings(settings);
    store.setConnectingState(true, Boolean(needsReconnect));
    renderAll();
    if (needsReconnect && !backendChanged) {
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
    if (res && res.accepted === false) {
      store.setConnectingState(false, false);
    } else if (res && res.accepted !== false) {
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
    const cmdId = `ui-send-${uiCmdSeq++}`;

    // Record immediately in sending state (supports both sync Mock IDs and async Python ACKs)
    const entry = store.recordOutgoingMessage(
      null,
      text,
      current.connection.mode === "secure",
      cmdId
    );
    els.messageInput.value = "";
    renderAll();

    const res = bridge.sendCommand
      ? await bridge.sendCommand("send_message", { text }, cmdId)
      : await bridge.sendMessage(text);

    if (res && res.accepted === false) {
      store.markCommandFailed(cmdId);
    } else if (res && res.message_id && !entry.hasServerId) {
      entry.id = res.message_id;
      entry.hasServerId = true;
    }
    renderAll();
  });

  els.btnAttachPdf.addEventListener("click", triggerSendPdfFlow);

  els.btnMockIncomingMsg.addEventListener("click", async () => {
    await bridge.triggerMockScenario("incoming_message");
  });

  els.btnMockIncomingPdf.addEventListener("click", async () => {
    await bridge.triggerMockScenario("incoming_pdf");
  });

  els.btnMockError.addEventListener("click", async () => {
    await bridge.triggerMockScenario("connection_error", {
      code: "CONNECTION_DROPPED",
      detail: "Simüle edilen ağ kesintisi: oturum çevrimdışı durumuna geçti.",
      fatal: true,
    });
  });

  async function initBackendMode() {
    if (typeof bridge.getBackendInfo === "function") {
      try {
        const info = await bridge.getBackendInfo();
        if (info && info.backendMode) {
          activeBackendMode = info.backendMode;
        }
      } catch (_err) {
        activeBackendMode = "mock";
      }
    }
    if (els.selectBackend) {
      els.selectBackend.value = activeBackendMode;
    }
    syncBackendToolbarVisibility();
  }

  applyTheme(loadSavedTheme(), false);
  syncModeSelectState();
  initBackendMode();
  renderAll();
})();
