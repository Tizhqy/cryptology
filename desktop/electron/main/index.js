"use strict";

const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { app, BrowserWindow, Menu, dialog, ipcMain, shell } = require("electron");

const {
  ELECTRON_CHANNELS,
  IPC_EVENTS,
  createEventEnvelope,
  validateCommandEnvelope,
} = require("../shared/ipc-contract");
const { MockIpcBridge } = require("./mock-bridge");
const { PythonIpcBridge } = require("./python-bridge");
const { getHardenedWebPreferences } = require("./window-security");

const isMockLaunch =
  process.argv.includes("--mock") || process.env.CRYPTOLOGY_MOCK === "1";

let mainWindow = null;
let activeBackendMode = isMockLaunch ? "mock" : "python";
let activeAdapter = null;

function resolveRendererEntry() {
  const appHtml = path.join(__dirname, "..", "renderer", "index.html");
  if (fs.existsSync(appHtml)) {
    return appHtml;
  }
  return path.join(__dirname, "..", "renderer", "pseudocode.html");
}

function emitToRenderer(eventEnvelope) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(ELECTRON_CHANNELS.EVENT, eventEnvelope);
  }
}

function resolveWritableAppRoot() {
  if (app.isPackaged) {
    return path.join(app.getPath("downloads"), "CryptologySecurityLab");
  }
  return path.resolve(__dirname, "..", "..", "..");
}

function createAdapterForMode(mode) {
  if (mode === "mock") {
    return new MockIpcBridge({ onEvent: emitToRenderer });
  }
  const bridgeOptions = {
    onEvent: emitToRenderer,
    onStderr: (line) => {
      process.stderr.write(`${line}\n`);
    },
  };
  if (app.isPackaged) {
    bridgeOptions.downloadsRoot = path.join(resolveWritableAppRoot(), "downloads");
  }
  return new PythonIpcBridge(bridgeOptions);
}

function resolveBackendAdapter() {
  if (!activeAdapter) {
    activeAdapter = createAdapterForMode(activeBackendMode);
  }
  return activeAdapter;
}

function disposeActiveAdapter() {
  if (activeAdapter && typeof activeAdapter.dispose === "function") {
    activeAdapter.dispose();
  }
  activeAdapter = null;
}

function switchBackendMode(requestedMode) {
  const nextMode = requestedMode === "mock" ? "mock" : "python";
  if (nextMode !== activeBackendMode || !activeAdapter) {
    disposeActiveAdapter();
    activeBackendMode = nextMode;
    activeAdapter = createAdapterForMode(activeBackendMode);
    emitToRenderer(
      createEventEnvelope(IPC_EVENTS.STATUS, {
        connected: false,
        client_id: null,
        mode: null,
        algorithm: null,
        server_fingerprint: null,
        session_established: false,
      })
    );
  }
  return { backendMode: activeBackendMode };
}

const ALLOWED_EXPORT_EXTENSIONS = new Set([".csv", ".json", ".txt", ".log"]);
const ALLOWED_REVEAL_EXTENSIONS = new Set([".pdf", ".csv", ".json"]);
const PEM_PRIVATE_BLOCK_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/gi;

function installApplicationMenu() {
  const template = [];
  if (process.platform === "darwin") {
    template.push({ role: "appMenu" });
  }
  template.push({
    label: "Edit",
    submenu: [
      { role: "undo" },
      { role: "redo" },
      { type: "separator" },
      { role: "cut" },
      { role: "copy" },
      { role: "paste" },
      { role: "selectAll" },
    ],
  });
  // Keep Ctrl+Shift+I free for the Lab Event Inspector (no DevTools accelerator conflict).
  if (process.env.CRYPTOLOGY_DEVTOOLS === "1") {
    template.push({
      label: "Developer",
      submenu: [{ role: "toggleDevTools", accelerator: "F12" }],
    });
  }
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function probeTcpEndpoint(host, port, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const startedNs = process.hrtime.bigint();
    let settled = false;
    const socket = net.createConnection({ host, port });

    const finish = (reachable, errorMessage = null) => {
      if (settled) {
        return;
      }
      settled = true;
      const elapsedMs = Number(process.hrtime.bigint() - startedNs) / 1_000_000;
      socket.destroy();
      resolve({
        reachable,
        host,
        port,
        rtt_ms: Number(elapsedMs.toFixed(2)),
        error: errorMessage,
        checked_at_utc: new Date().toISOString(),
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true, null));
    socket.once("timeout", () => finish(false, `TCP connection timed out after ${timeoutMs} ms.`));
    socket.once("error", (err) => finish(false, err.message));
  });
}

function registerIpcHandlers() {
  ipcMain.handle(ELECTRON_CHANNELS.BACKEND_INFO, async () => {
    return { backendMode: activeBackendMode };
  });

  ipcMain.handle(ELECTRON_CHANNELS.SWITCH_BACKEND, async (_event, request = {}) => {
    return switchBackendMode(request.backendMode);
  });

  ipcMain.handle(ELECTRON_CHANNELS.COMMAND, async (_event, rawEnvelope) => {
    try {
      const validated = validateCommandEnvelope(rawEnvelope);
      return await resolveBackendAdapter().handleCommand(validated);
    } catch (error) {
      const commandId =
        rawEnvelope && typeof rawEnvelope === "object" ? rawEnvelope.id : undefined;
      const errEnvelope = createEventEnvelope(
        IPC_EVENTS.ERROR,
        {
          code: "VALIDATION_ERROR",
          detail: error instanceof Error ? error.message : String(error),
          fatal: false,
        },
        commandId
      );
      emitToRenderer(errEnvelope);
      return { accepted: false, error: errEnvelope.payload };
    }
  });

  ipcMain.handle(ELECTRON_CHANNELS.PICK_PDF, async () => {
    if (!mainWindow || mainWindow.isDestroyed()) {
      return { canceled: true, filePath: null };
    }
    const result = await dialog.showOpenDialog(mainWindow, {
      title: "Select PDF Document to Transfer",
      properties: ["openFile"],
      filters: [{ name: "PDF Documents", extensions: ["pdf"] }],
    });
    if (result.canceled || !result.filePaths.length) {
      return { canceled: true, filePath: null };
    }
    return { canceled: false, filePath: result.filePaths[0] };
  });

  ipcMain.handle(ELECTRON_CHANNELS.REVEAL_FILE, async (_event, request = {}) => {
    const rawPath = typeof request.path === "string" ? request.path.trim() : "";
    const ext = path.extname(rawPath).toLowerCase();
    if (!rawPath || !ALLOWED_REVEAL_EXTENSIONS.has(ext)) {
      return {
        revealed: false,
        reason: "Only saved .pdf, .csv, or .json paths can be revealed.",
      };
    }
    const baseRoot = resolveWritableAppRoot();
    const resolvedPath = path.isAbsolute(rawPath) ? rawPath : path.resolve(baseRoot, rawPath);
    if (!fs.existsSync(resolvedPath)) {
      return { revealed: false, reason: "Saved file does not exist on disk.", resolvedPath };
    }
    shell.showItemInFolder(resolvedPath);
    return { revealed: true, resolvedPath };
  });

  ipcMain.handle(ELECTRON_CHANNELS.SAVE_EXPORT, async (_event, request = {}) => {
    if (!mainWindow || mainWindow.isDestroyed()) {
      return { canceled: true, filePath: null };
    }
    const defaultName =
      typeof request.defaultName === "string" && request.defaultName.trim()
        ? path.basename(request.defaultName.trim())
        : "export.json";
    const requestedExt = path.extname(defaultName).toLowerCase();
    if (!ALLOWED_EXPORT_EXTENSIONS.has(requestedExt)) {
      return {
        canceled: true,
        filePath: null,
        error: "Export supports only .csv, .json, .txt, or .log files.",
      };
    }
    if (typeof request.content !== "string") {
      return { canceled: true, filePath: null, error: "Export content must be a UTF-8 string." };
    }

    const sanitizedContent = request.content.replace(
      PEM_PRIVATE_BLOCK_PATTERN,
      "[REDACTED_PRIVATE_KEY]"
    );
    const filterName = requestedExt.slice(1).toUpperCase();
    const result = await dialog.showSaveDialog(mainWindow, {
      title: typeof request.title === "string" ? request.title : "Dışa Aktar",
      defaultPath: defaultName,
      filters: [{ name: `${filterName} Files`, extensions: [requestedExt.slice(1)] }],
    });

    if (result.canceled || !result.filePath) {
      return { canceled: true, filePath: null };
    }

    let finalPath = result.filePath;
    if (!ALLOWED_EXPORT_EXTENSIONS.has(path.extname(finalPath).toLowerCase())) {
      finalPath = `${finalPath}${requestedExt}`;
    }
    fs.writeFileSync(finalPath, sanitizedContent, "utf8");
    return { canceled: false, filePath: finalPath };
  });

  ipcMain.handle(ELECTRON_CHANNELS.TEST_CONNECTION, async (_event, request = {}) => {
    const host = typeof request.host === "string" ? request.host.trim() : "";
    const port = Number(request.port);
    if (!host) {
      return {
        reachable: false,
        host: "",
        port,
        rtt_ms: 0,
        error: "Host cannot be empty.",
        checked_at_utc: new Date().toISOString(),
      };
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        reachable: false,
        host,
        port,
        rtt_ms: 0,
        error: "Port must be an integer between 1 and 65535.",
        checked_at_utc: new Date().toISOString(),
      };
    }
    return probeTcpEndpoint(host, port, 3000);
  });

  ipcMain.handle(ELECTRON_CHANNELS.MOCK_SCENARIO, async (_event, request = {}) => {
    const adapter = resolveBackendAdapter();
    if (typeof adapter.triggerScenario === "function") {
      return adapter.triggerScenario(request.scenario, request.options || {});
    }
    return {
      triggered: false,
      reason: "Mock scenarios are disabled while connected to the live Python bridge.",
    };
  });
}

function createMainWindow() {
  const preloadPath = path.join(__dirname, "..", "preload", "preload.js");
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 640,
    minHeight: 500,
    title: "Cryptology Security Lab — Secure Messenger",
    backgroundColor: "#0e1621",
    webPreferences: getHardenedWebPreferences(preloadPath),
  });

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event) => {
    event.preventDefault();
  });

  mainWindow.loadFile(resolveRendererEntry());
  return mainWindow;
}

app.whenReady().then(() => {
  installApplicationMenu();
  registerIpcHandlers();
  createMainWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on("before-quit", () => {
  disposeActiveAdapter();
});

app.on("window-all-closed", () => {
  disposeActiveAdapter();
  if (process.platform !== "darwin") {
    app.quit();
  }
});
