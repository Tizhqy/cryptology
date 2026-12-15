"use strict";

const { contextBridge, ipcRenderer } = require("electron");

const CHANNELS = Object.freeze({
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

let nextCommandCounter = 1;

function nextCommandId() {
  const id = `ui-cmd-${nextCommandCounter}`;
  nextCommandCounter += 1;
  return id;
}

function sendCommand(command, payload = {}, id = nextCommandId()) {
  return ipcRenderer.invoke(CHANNELS.COMMAND, {
    id,
    command,
    payload,
  });
}

const cryptologyBridge = Object.freeze({
  sendCommand,
  connect: (options) => sendCommand("connect", options),
  disconnect: () => sendCommand("disconnect"),
  sendMessage: (text) => sendCommand("send_message", { text }),
  sendFile: (filePath) => sendCommand("send_file", { path: filePath }),
  getStatus: () => sendCommand("get_status"),
  runBenchmark: (options = {}) => sendCommand("run_benchmark", options),
  runAesTest: (options = {}) => sendCommand("run_aes_test", options),
  pickPdfFile: () => ipcRenderer.invoke(CHANNELS.PICK_PDF),
  revealFile: (savedPath) => ipcRenderer.invoke(CHANNELS.REVEAL_FILE, { path: savedPath }),
  saveExportFile: (options = {}) => ipcRenderer.invoke(CHANNELS.SAVE_EXPORT, options),
  testConnection: (options = {}) => ipcRenderer.invoke(CHANNELS.TEST_CONNECTION, options),
  getBackendInfo: () => ipcRenderer.invoke(CHANNELS.BACKEND_INFO),
  switchBackend: (backendMode) =>
    ipcRenderer.invoke(CHANNELS.SWITCH_BACKEND, { backendMode }),
  triggerMockScenario: (scenario, options = {}) =>
    ipcRenderer.invoke(CHANNELS.MOCK_SCENARIO, { scenario, options }),
  onEvent: (listener) => {
    if (typeof listener !== "function") {
      throw new TypeError("Event listener must be a function.");
    }
    const wrapped = (_ipcEvent, envelope) => {
      listener(envelope);
    };
    ipcRenderer.on(CHANNELS.EVENT, wrapped);
    return () => {
      ipcRenderer.removeListener(CHANNELS.EVENT, wrapped);
    };
  },
});

contextBridge.exposeInMainWorld("cryptologyBridge", cryptologyBridge);
