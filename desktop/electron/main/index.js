"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { app, BrowserWindow, dialog, ipcMain, shell } = require("electron");

const {
  ELECTRON_CHANNELS,
  IPC_EVENTS,
  createEventEnvelope,
  validateCommandEnvelope,
} = require("../shared/ipc-contract");
const { getHardenedWebPreferences } = require("./window-security");

let mainWindow = null;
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

function resolveBackendAdapter() {
  if (activeAdapter) {
    return activeAdapter;
  }
  const mockModulePath = path.join(__dirname, "mock-bridge.js");
  if (fs.existsSync(mockModulePath)) {
    const { MockIpcBridge } = require("./mock-bridge");
    activeAdapter = new MockIpcBridge({ onEvent: emitToRenderer });
    return activeAdapter;
  }
  activeAdapter = {
    handleCommand(envelope) {
      emitToRenderer(
        createEventEnvelope(
          IPC_EVENTS.STATUS,
          {
            connected: false,
            client_id: null,
            mode: null,
            algorithm: null,
            server_fingerprint: null,
            session_established: false,
          },
          envelope.id
        )
      );
      return { accepted: true, mode: "stub" };
    },
    triggerScenario() {
      return { triggered: false, reason: "Mock bridge module not loaded yet." };
    },
  };
  return activeAdapter;
}

function registerIpcHandlers() {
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
    if (!rawPath || !rawPath.toLowerCase().endsWith(".pdf")) {
      return { revealed: false, reason: "Only saved .pdf paths can be revealed." };
    }
    const repoRoot = path.resolve(__dirname, "..", "..", "..");
    const resolvedPath = path.isAbsolute(rawPath) ? rawPath : path.resolve(repoRoot, rawPath);
    if (!fs.existsSync(resolvedPath)) {
      return { revealed: false, reason: "Saved PDF file does not exist on disk.", resolvedPath };
    }
    shell.showItemInFolder(resolvedPath);
    return { revealed: true, resolvedPath };
  });

  ipcMain.handle(ELECTRON_CHANNELS.MOCK_SCENARIO, async (_event, request = {}) => {
    const adapter = resolveBackendAdapter();
    if (typeof adapter.triggerScenario === "function") {
      return adapter.triggerScenario(request.scenario, request.options || {});
    }
    return { triggered: false };
  });
}

function createMainWindow() {
  const preloadPath = path.join(__dirname, "..", "preload", "preload.js");
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 920,
    minHeight: 600,
    title: "Cryptology Security Lab — Secure Messenger",
    backgroundColor: "#0f172a",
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
  registerIpcHandlers();
  createMainWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});
