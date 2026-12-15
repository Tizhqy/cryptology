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

  const bridge = window.cryptologyBridge || createBrowserPreviewShim();
  let uiCmdSeq = 1;
  let activeBackendMode = "mock";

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
    offlineNoticeBar: document.getElementById("offline-notice-bar"),
    btnOfflineConnect: document.getElementById("btn-offline-connect"),
    composerForm: document.getElementById("chat-composer-form"),
    messageInput: document.getElementById("message-input"),
    btnSendMessage: document.getElementById("btn-send-message"),
    btnAttachPdf: document.getElementById("btn-attach-pdf"),
    btnOpenSettings: document.getElementById("btn-open-settings"),
    btnHeaderSettings: document.getElementById("btn-header-settings"),
    btnCloseSettings: document.getElementById("btn-close-settings"),
    btnDisconnect: document.getElementById("btn-disconnect"),
    btnOpenLabTests: document.getElementById("btn-open-lab-tests"),
    btnCloseLabTests: document.getElementById("btn-close-lab-tests"),
    labTestsModal: document.getElementById("lab-tests-modal"),
    inputBenchIterations: document.getElementById("input-bench-iterations"),
    btnRunBenchmark: document.getElementById("btn-run-benchmark"),
    benchmarkOutput: document.getElementById("benchmark-output"),
    inputAesKeyHex: document.getElementById("input-aes-key-hex"),
    inputAesPtHex: document.getElementById("input-aes-pt-hex"),
    btnRunAesTest: document.getElementById("btn-run-aes-test"),
    aesTestOutput: document.getElementById("aes-test-output"),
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
      async triggerMockScenario(scenario, options = {}) {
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

  function openSettingsModal() {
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
    els.connectionBar.classList.remove("status-connected", "status-insecure", "status-disconnected");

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
        fill.className = "file-progress-fill";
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
                els.toastBanner.textContent = res.reason;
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

    els.chatMessages.scrollTop = els.chatMessages.scrollHeight;
  }

  function renderLabTestResults(state) {
    if (els.benchmarkOutput && state.lastBenchmarkResult) {
      const bench = state.lastBenchmarkResult;
      const rows = Array.isArray(bench.results) ? bench.results : [];
      els.benchmarkOutput.textContent = "";

      const table = document.createElement("table");
      table.className = "bench-table";
      const thead = document.createElement("thead");
      const headRow = document.createElement("tr");
      [
        "Yöntem",
        "N (Hata)",
        "Sunucu Keygen (ms)",
        "İstemci Keygen (ms)",
        "Değişim+RTT (ms)",
        "Frame (B)",
        "Wireshark Tahmini (B)",
      ].forEach((label) => {
        const th = document.createElement("th");
        th.textContent = label;
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      rows.forEach((r) => {
        const tr = document.createElement("tr");
        const srvKg = r.avg_server_key_generation_ms ?? r.avg_key_generation_ms ?? 0;
        const cliKg = r.avg_client_key_generation_ms ?? 0;
        const wireEst = r.avg_estimated_wireshark_bytes ?? (Number(r.avg_network_bytes || 0) + 324);
        const cells = [
          String(r.method || ""),
          `${r.sample_count ?? 0} (${r.failed_attempts ?? 0})`,
          Number(srvKg).toFixed(4),
          Number(cliKg).toFixed(4),
          Number(r.avg_key_exchange_ms || 0).toFixed(4),
          String(r.avg_network_bytes ?? 0),
          String(wireEst),
        ];
        cells.forEach((val) => {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      els.benchmarkOutput.appendChild(table);

      const note = document.createElement("div");
      note.className = "lab-meta-note";
      note.textContent = bench.simulated_mock
        ? "Uyarı: Mock simülatör değerleri gösteriliyor. Gerçek ölçümler için Canlı Python Core seçin."
        : `Gerçek ölçüm (${bench.timer_source || "perf_counter_ns"}) · Özet CSV: ${bench.summary_csv_path || "results/benchmark_summary.csv"}`;
      els.benchmarkOutput.appendChild(note);
    }

    if (els.aesTestOutput && state.lastAesTestResult) {
      const aes = state.lastAesTestResult;
      const statusText = aes.match ? "✓ BİREBİR EŞLEŞTİ" : "✕ UYUŞMAZLIK";
      els.aesTestOutput.textContent =
        `${statusText} | Manuel: ${aes.manual_hex} (${aes.manual_ms} ms) | ` +
        `Kütüphane: ${aes.library_hex} (${aes.library_ms} ms)`;
    }
  }

  function renderAll() {
    const state = store.getState();
    renderConnectionHeader(state);
    renderConversationList(state);
    renderChatTimeline(state);
    renderLabTestResults(state);
  }

  bridge.onEvent((envelope) => {
    store.applyIpcEvent(envelope);
    renderAll();
  });

  els.selectMode.addEventListener("change", syncModeSelectState);
  els.btnOpenSettings.addEventListener("click", openSettingsModal);
  els.btnHeaderSettings.addEventListener("click", openSettingsModal);
  els.btnOfflineConnect.addEventListener("click", openSettingsModal);
  els.btnCloseSettings.addEventListener("click", closeSettingsModal);

  if (els.btnOpenLabTests && els.labTestsModal) {
    els.btnOpenLabTests.addEventListener("click", () => {
      els.labTestsModal.classList.remove("hidden");
    });
    els.btnCloseLabTests.addEventListener("click", () => {
      els.labTestsModal.classList.add("hidden");
    });
  }

  if (els.btnRunBenchmark) {
    els.btnRunBenchmark.addEventListener("click", async () => {
      const iterations = Math.max(1, Math.min(50, Number(els.inputBenchIterations.value || 10)));
      els.btnRunBenchmark.disabled = true;
      els.benchmarkOutput.textContent = `4 algoritma × ${iterations} bağımsız handshake ölçülüyor, lütfen bekleyin...`;
      try {
        await bridge.runBenchmark({
          algorithms: ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"],
          iterations,
        });
      } finally {
        els.btnRunBenchmark.disabled = false;
      }
    });
  }

  if (els.btnRunAesTest) {
    els.btnRunAesTest.addEventListener("click", async () => {
      els.btnRunAesTest.disabled = true;
      try {
        await bridge.runAesTest({
          key_hex: els.inputAesKeyHex.value.trim(),
          plaintext_hex: els.inputAesPtHex.value.trim(),
        });
      } finally {
        els.btnRunAesTest.disabled = false;
      }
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

  els.btnAttachPdf.addEventListener("click", async () => {
    store.clearError();
    const picked = await bridge.pickPdfFile();
    if (!picked || picked.canceled || !picked.filePath) {
      return;
    }
    const current = store.getState();
    const cmdId = `ui-file-${uiCmdSeq++}`;
    const fileName = picked.filePath.split(/[\\/]/).pop() || "document.pdf";
    const entry = store.recordOutgoingFile(
      null,
      fileName,
      current.connection.mode === "secure",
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
  });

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

  syncModeSelectState();
  initBackendMode();
  renderAll();
})();
