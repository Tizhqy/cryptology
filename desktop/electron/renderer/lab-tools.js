(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.LabTools = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const SHORTCUT_DEFINITIONS = Object.freeze([
    {
      action: "open_settings",
      keys: "Ctrl+,",
      label: "Bağlantı Ayarları",
      description: "IP, port, istemci kimliği, mod ve algoritma ayarları",
    },
    {
      action: "open_benchmark",
      keys: "Ctrl+Shift+B",
      label: "Benchmark",
      description: "Dört anahtar değişimi yöntemi için ölçüm ve CSV/JSON dışa aktarım",
    },
    {
      action: "open_inspector",
      keys: "Ctrl+Shift+I",
      label: "Olay İnceleyici",
      description: "Gerçek IPC olay akışı (gizli anahtarlar filtrelenir)",
    },
    {
      action: "open_aes_test",
      keys: "Ctrl+Shift+A",
      label: "Manuel AES Testi",
      description: "Manuel AES-128 ile kütüphane AES blok karşılaştırması",
    },
    {
      action: "open_connection_test",
      keys: "Ctrl+Shift+T",
      label: "Bağlantı Testi",
      description: "TCP erişilebilirlik, RTT ve aktif oturum durumu kontrolü",
    },
    {
      action: "export_logs",
      keys: "Ctrl+Shift+L",
      label: "Log Dışa Aktar",
      description: "Temizlenmiş olay günlüğünü JSON dosyası olarak kaydet",
    },
    {
      action: "send_pdf",
      keys: "Ctrl+O",
      label: "PDF Gönder",
      description: "PDF dosyası seç ve aktif oturum üzerinden gönder",
    },
    {
      action: "reconnect",
      keys: "Ctrl+Shift+R",
      label: "Yeniden Bağlan",
      description: "Mevcut ayarlarla bağlantıyı sıfırlayıp yeniden kur",
    },
  ]);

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

  const PEM_PRIVATE_PATTERN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/gi;
  const HEX_16_BYTE_PATTERN = /^[0-9a-fA-F]{32}$/;

  /**
   * Map keyboard events (including Turkish keyboard layouts via event.code fallback)
   * to Week 2 lab shortcut actions.
   */
  function resolveShortcutAction(eventLike) {
    if (!eventLike || typeof eventLike !== "object") {
      return null;
    }

    const rawKey = typeof eventLike.key === "string" ? eventLike.key : "";
    const keyLower = rawKey.toLowerCase();
    const code = typeof eventLike.code === "string" ? eventLike.code : "";
    const hasPrimaryModifier = Boolean(eventLike.ctrlKey || eventLike.metaKey);
    const hasShift = Boolean(eventLike.shiftKey);
    const hasAlt = Boolean(eventLike.altKey);

    if (keyLower === "escape" || code === "Escape") {
      return "close_modal";
    }

    if (!hasPrimaryModifier || hasAlt) {
      return null;
    }

    if (!hasShift) {
      if (rawKey === "," || code === "Comma") {
        return "open_settings";
      }
      if (keyLower === "o" || code === "KeyO") {
        return "send_pdf";
      }
      return null;
    }

    if (keyLower === "b" || code === "KeyB") {
      return "open_benchmark";
    }
    if (keyLower === "i" || code === "KeyI") {
      return "open_inspector";
    }
    if (keyLower === "a" || code === "KeyA") {
      return "open_aes_test";
    }
    if (keyLower === "t" || code === "KeyT") {
      return "open_connection_test";
    }
    if (keyLower === "l" || code === "KeyL") {
      return "export_logs";
    }
    if (keyLower === "r" || code === "KeyR") {
      return "reconnect";
    }

    return null;
  }

  function toFiniteNumber(value, fallback = null) {
    if (value === null || value === undefined || value === "") {
      return fallback;
    }
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  /**
   * Normalize benchmark summary rows emitted by Python KeyExchangeMeasurementRecorder,
   * MockIpcBridge, or optional partner Week 2 extensions.
   */
  function normalizeBenchmarkRows(benchmarkPayload) {
    if (!benchmarkPayload || typeof benchmarkPayload !== "object") {
      return [];
    }

    const rawRows = Array.isArray(benchmarkPayload.results)
      ? benchmarkPayload.results
      : Array.isArray(benchmarkPayload.summary)
      ? benchmarkPayload.summary
      : [];

    const fallbackIterations = toFiniteNumber(benchmarkPayload.iterations, 0);
    const payloadSimulated = Boolean(benchmarkPayload.simulated_mock);

    return rawRows
      .filter((row) => row && typeof row === "object")
      .map((row) => {
        const method = String(row.method || row.algorithm || "unknown");
        const role = String(row.role || "client");
        const sampleCount = toFiniteNumber(row.sample_count ?? row.runs, fallbackIterations) ?? 0;
        const avgKeyGen = toFiniteNumber(
          row.avg_key_generation_ms ?? row.key_generation_ms,
          0
        );
        const avgKeyExch = toFiniteNumber(
          row.avg_key_exchange_ms ?? row.key_exchange_ms,
          0
        );
        const minKeyExch = toFiniteNumber(row.min_key_exchange_ms, avgKeyExch);
        const maxKeyExch = toFiniteNumber(row.max_key_exchange_ms, avgKeyExch);
        const avgBytesSent = toFiniteNumber(row.avg_bytes_sent ?? row.bytes_sent, 0);
        const avgBytesRecv = toFiniteNumber(row.avg_bytes_received ?? row.bytes_received, 0);
        const avgNetBytes = toFiniteNumber(
          row.avg_network_bytes ?? row.network_bytes,
          avgBytesSent + avgBytesRecv
        );
        const failedCount = toFiniteNumber(row.failed_attempts ?? row.failed_count, 0);
        const retryCount = toFiniteNumber(row.retry_count, 0);
        const serverAvgKeyGen = toFiniteNumber(
          row.avg_server_key_generation_ms ?? row.server_avg_key_generation_ms,
          null
        );
        const clientAvgKeyGen = toFiniteNumber(row.avg_client_key_generation_ms, null);
        const estimatedWireBytes = toFiniteNumber(row.avg_estimated_wireshark_bytes, null);

        return {
          method,
          role,
          sample_count: sampleCount,
          failed_attempts: failedCount,
          retry_count: retryCount,
          avg_server_key_generation_ms: serverAvgKeyGen,
          avg_client_key_generation_ms: clientAvgKeyGen,
          avg_key_generation_ms: avgKeyGen,
          avg_key_exchange_ms: avgKeyExch,
          min_key_exchange_ms: minKeyExch,
          max_key_exchange_ms: maxKeyExch,
          avg_bytes_sent: avgBytesSent,
          avg_bytes_received: avgBytesRecv,
          avg_network_bytes: avgNetBytes,
          avg_estimated_wireshark_bytes: estimatedWireBytes,
          failed_count: failedCount,
          server_avg_key_generation_ms: serverAvgKeyGen,
          rtt_included: row.rtt_included !== undefined ? Boolean(row.rtt_included) : true,
          simulated_mock: Boolean(row.simulated_mock ?? payloadSimulated),
        };
      });
  }

  function escapeCsvCell(value) {
    const str = value === null || value === undefined ? "" : String(value);
    if (/[",\r\n]/.test(str)) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  }

  function formatBenchmarkCsv(benchmarkPayload) {
    const header = [
      "method",
      "role",
      "sample_count",
      "avg_key_generation_ms",
      "avg_key_exchange_ms",
      "min_key_exchange_ms",
      "max_key_exchange_ms",
      "avg_bytes_sent",
      "avg_bytes_received",
      "avg_network_bytes",
      "simulated_mock",
      "avg_server_key_generation_ms",
      "avg_client_key_generation_ms",
      "failed_attempts",
      "avg_estimated_wireshark_bytes",
    ];
    const rows = normalizeBenchmarkRows(benchmarkPayload);
    const lines = [header.join(",")];
    for (const row of rows) {
      lines.push(
        header.map((col) => escapeCsvCell(row[col])).join(",")
      );
    }
    return `${lines.join("\n")}\n`;
  }

  /**
   * Defense-in-depth sanitizer ensuring secrets and private PEM material are
   * never shown in the Event Inspector or exported logs.
   */
  function sanitizeInspectorValue(value) {
    if (value === null || value === undefined) {
      return value;
    }
    if (typeof value === "string") {
      if (PEM_PRIVATE_PATTERN.test(value)) {
        PEM_PRIVATE_PATTERN.lastIndex = 0;
        return value.replace(PEM_PRIVATE_PATTERN, "[REDACTED_PRIVATE_KEY]");
      }
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((entry) => sanitizeInspectorValue(entry));
    }
    if (typeof value === "object") {
      const cleaned = {};
      for (const [key, entry] of Object.entries(value)) {
        if (FORBIDDEN_SECRET_KEYS.has(String(key).toLowerCase())) {
          continue;
        }
        cleaned[key] = sanitizeInspectorValue(entry);
      }
      return cleaned;
    }
    return value;
  }

  function formatInspectorLogExport(inspectorEvents, connectionState = {}, settings = {}) {
    const events = Array.isArray(inspectorEvents)
      ? inspectorEvents.map((ev) => sanitizeInspectorValue(ev))
      : [];
    const safeConnection = sanitizeInspectorValue({
      connected: Boolean(connectionState.connected),
      client_id: connectionState.client_id || settings.client_id || null,
      mode: connectionState.mode || settings.mode || null,
      algorithm: connectionState.algorithm || null,
      host: settings.host || null,
      port: settings.port || null,
      server_fingerprint: connectionState.server_fingerprint || null,
      session_established: Boolean(connectionState.session_established),
    });

    const exportDoc = {
      exported_at_utc: new Date().toISOString(),
      app: "Cryptology Security Lab Desktop",
      connection_summary: safeConnection,
      event_count: events.length,
      events,
    };
    return JSON.stringify(exportDoc, null, 2);
  }

  function validateHexBlock16(raw) {
    const normalized = typeof raw === "string" ? raw.trim().replace(/\s+/g, "").toLowerCase() : "";
    if (!normalized) {
      return {
        valid: false,
        normalized: "",
        error: "16 baytlık (32 hex karakter) değer boş bırakılamaz.",
      };
    }
    if (!HEX_16_BYTE_PATTERN.test(normalized)) {
      return {
        valid: false,
        normalized,
        error: "Değer tam olarak 32 adet hex karakter (0-9, a-f) olmalıdır (16 bayt).",
      };
    }
    return { valid: true, normalized, error: null };
  }

  const AVAILABLE_THEMES = Object.freeze(["night", "tinted", "day"]);
  const THEME_LABELS = Object.freeze({
    night: "Gece (Telegram)",
    tinted: "Koyu (Tinted)",
    day: "Gündüz (Açık)",
  });

  function normalizeTheme(raw) {
    const candidate = typeof raw === "string" ? raw.trim().toLowerCase() : "";
    return AVAILABLE_THEMES.includes(candidate) ? candidate : "night";
  }

  function resolveNextTheme(currentTheme) {
    const current = normalizeTheme(currentTheme);
    const idx = AVAILABLE_THEMES.indexOf(current);
    return AVAILABLE_THEMES[(idx + 1) % AVAILABLE_THEMES.length];
  }

  return {
    AVAILABLE_THEMES,
    SHORTCUT_DEFINITIONS,
    THEME_LABELS,
    escapeCsvCell,
    formatBenchmarkCsv,
    formatInspectorLogExport,
    normalizeBenchmarkRows,
    normalizeTheme,
    resolveNextTheme,
    resolveShortcutAction,
    sanitizeInspectorValue,
    validateHexBlock16,
  };
});
