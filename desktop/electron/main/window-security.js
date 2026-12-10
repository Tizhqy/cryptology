"use strict";

const path = require("node:path");

/**
 * Hardened Electron BrowserWindow security policy required by docs/IPC_CONTRACT.md:
 * - contextIsolation: true
 * - nodeIntegration: false
 * - sandbox: true
 */
function getHardenedWebPreferences(preloadPath) {
  if (typeof preloadPath !== "string" || !path.isAbsolute(preloadPath)) {
    throw new Error("preloadPath must be an absolute file path.");
  }
  return Object.freeze({
    preload: preloadPath,
    contextIsolation: true,
    nodeIntegration: false,
    nodeIntegrationInWorker: false,
    sandbox: true,
    webSecurity: true,
    allowRunningInsecureContent: false,
    spellcheck: false,
  });
}

module.exports = {
  getHardenedWebPreferences,
};
