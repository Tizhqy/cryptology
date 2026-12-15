"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const {
  IPC_COMMANDS,
  IPC_EVENTS,
  createEventEnvelope,
  parseJsonLine,
  sanitizeEventPayload,
  serializeJsonLine,
  validateCommandEnvelope,
} = require("../shared/ipc-contract");

const DEFAULT_REPO_ROOT = path.resolve(__dirname, "..", "..", "..");

function resolvePythonExecutable(repoRoot = DEFAULT_REPO_ROOT) {
  if (process.env.CRYPTOLOGY_PYTHON && process.env.CRYPTOLOGY_PYTHON.trim()) {
    return process.env.CRYPTOLOGY_PYTHON.trim();
  }
  const winVenv = path.join(repoRoot, ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winVenv)) {
    return winVenv;
  }
  const posixVenv = path.join(repoRoot, ".venv", "bin", "python");
  if (fs.existsSync(posixVenv)) {
    return posixVenv;
  }
  return process.platform === "win32" ? "python" : "python3";
}

function resolveBridgeScriptPath(repoRoot = DEFAULT_REPO_ROOT) {
  return path.join(repoRoot, "src", "clients", "client-app", "client_bridge.py");
}

function resolvePackagedBridgeExecutable(resourcesPath = process.resourcesPath) {
  if (process.env.CRYPTOLOGY_CLIENT_BIN && process.env.CRYPTOLOGY_CLIENT_BIN.trim()) {
    return process.env.CRYPTOLOGY_CLIENT_BIN.trim();
  }
  if (!resourcesPath || typeof resourcesPath !== "string") {
    return null;
  }
  const binaryName =
    process.platform === "win32" ? "cryptology-client.exe" : "cryptology-client";
  const candidate = path.join(resourcesPath, "python-core", binaryName);
  return fs.existsSync(candidate) ? candidate : null;
}

class PythonIpcBridge {
  /**
   * Spawns the Python JSON Lines bridge (`client_bridge.py` or packaged PyInstaller binary)
   * without a shell (`shell: false`) and exchanges NDJSON commands/events over stdin/stdout
   * while keeping logs on stderr.
   */
  constructor(options = {}) {
    this._repoRoot = options.repoRoot || DEFAULT_REPO_ROOT;
    const hasExplicitScriptOrPython = Boolean(
      options.pythonExecutable || options.bridgeScriptPath
    );
    this._packagedExecutable =
      options.packagedExecutable ||
      (!hasExplicitScriptOrPython
        ? resolvePackagedBridgeExecutable(options.resourcesPath)
        : null);
    this._pythonExecutable =
      options.pythonExecutable || resolvePythonExecutable(this._repoRoot);
    this._bridgeScriptPath =
      options.bridgeScriptPath || resolveBridgeScriptPath(this._repoRoot);
    this._downloadsRoot = options.downloadsRoot || path.join(this._repoRoot, "downloads");
    this._spawnFn = options.spawnFn || spawn;
    this._onEvent = typeof options.onEvent === "function" ? options.onEvent : () => {};
    this._onStderr =
      typeof options.onStderr === "function"
        ? options.onStderr
        : (line) => {
            if (line) {
              process.stderr.write(`${line}\n`);
            }
          };

    this._child = null;
    this._stdoutBuffer = "";
    this._stderrBuffer = "";
    this._disposing = false;
  }

  isRunning() {
    return Boolean(this._child && this._child.exitCode === null && !this._child.killed);
  }

  start() {
    if (this.isRunning()) {
      return;
    }
    this._disposing = false;
    this._stdoutBuffer = "";
    this._stderrBuffer = "";

    const spawnCommand = this._packagedExecutable || this._pythonExecutable;
    const spawnArgs = this._packagedExecutable ? [] : [this._bridgeScriptPath];
    const spawnCwd = this._packagedExecutable
      ? path.dirname(this._packagedExecutable)
      : this._repoRoot;

    const child = this._spawnFn(spawnCommand, spawnArgs, {
      cwd: spawnCwd,
      shell: false,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        PYTHONUNBUFFERED: "1",
        PYTHONUTF8: "1",
        PYTHONIOENCODING: "utf-8",
      },
    });

    this._child = child;

    child.stdout.on("data", (chunk) => {
      this._handleStdoutChunk(chunk);
    });

    child.stderr.on("data", (chunk) => {
      this._handleStderrChunk(chunk);
    });

    child.on("error", (err) => {
      this._onStderr(`[python-bridge] Process spawn error: ${err.message}`);
      if (!this._disposing) {
        this._onEvent(
          createEventEnvelope(IPC_EVENTS.ERROR, {
            code: "PYTHON_SPAWN_FAILED",
            detail: `Failed to start Python bridge (${spawnCommand}): ${err.message}`,
            fatal: true,
          })
        );
      }
    });

    child.on("close", (code, signal) => {
      const wasActive = this._child === child;
      if (wasActive) {
        this._child = null;
      }
      if (!this._disposing && wasActive) {
        this._onStderr(
          `[python-bridge] Exited unexpectedly (code=${String(code)}, signal=${String(signal)})`
        );
        this._onEvent(
          createEventEnvelope(IPC_EVENTS.ERROR, {
            code: "PYTHON_BRIDGE_EXITED",
            detail: `Python IPC bridge terminated (code=${String(code)})`,
            fatal: true,
          })
        );
        this._onEvent(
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
    });
  }

  _handleStdoutChunk(chunk) {
    this._stdoutBuffer += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
    let newlineIndex = this._stdoutBuffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const rawLine = this._stdoutBuffer.slice(0, newlineIndex).replace(/\r$/, "");
      this._stdoutBuffer = this._stdoutBuffer.slice(newlineIndex + 1);
      if (rawLine.trim().length > 0) {
        this._processStdoutLine(rawLine);
      }
      newlineIndex = this._stdoutBuffer.indexOf("\n");
    }
  }

  _processStdoutLine(rawLine) {
    try {
      const parsed = parseJsonLine(rawLine);
      const sanitized = {
        event: String(parsed.event || "unknown"),
        timestamp_utc: parsed.timestamp_utc || new Date().toISOString(),
        payload: sanitizeEventPayload(parsed.payload || {}),
        ...(parsed.command_id ? { command_id: String(parsed.command_id) } : {}),
      };
      this._onEvent(sanitized);
    } catch (err) {
      this._onStderr(`[python-bridge] Non-JSON stdout frame ignored: ${rawLine}`);
      this._onEvent(
        createEventEnvelope(IPC_EVENTS.ERROR, {
          code: "PROTOCOL_STDOUT_INVALID",
          detail: `Invalid JSON line from Python bridge: ${err.message}`,
          fatal: false,
        })
      );
    }
  }

  _handleStderrChunk(chunk) {
    this._stderrBuffer += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
    let newlineIndex = this._stderrBuffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const line = this._stderrBuffer.slice(0, newlineIndex).replace(/\r$/, "");
      this._stderrBuffer = this._stderrBuffer.slice(newlineIndex + 1);
      if (line.trim().length > 0) {
        this._onStderr(line);
      }
      newlineIndex = this._stderrBuffer.indexOf("\n");
    }
  }

  handleCommand(rawEnvelope) {
    const validated = validateCommandEnvelope(rawEnvelope);
    this.start();

    if (!this._child || !this._child.stdin || this._child.stdin.destroyed) {
      throw new Error("Python IPC bridge stdin stream is not available.");
    }

    const outboundPayload = { ...validated.payload };
    if (
      validated.command === IPC_COMMANDS.CONNECT &&
      !outboundPayload.downloads_dir &&
      outboundPayload.client_id
    ) {
      outboundPayload.downloads_dir = path.join(this._downloadsRoot, outboundPayload.client_id);
    }

    const outboundEnvelope = {
      ...(validated.id ? { id: validated.id } : {}),
      command: validated.command,
      payload: outboundPayload,
    };

    this._child.stdin.write(serializeJsonLine(outboundEnvelope), "utf8");
    return {
      accepted: true,
      mode: "python",
      command_id: validated.id || null,
    };
  }

  dispose() {
    this._disposing = true;
    const child = this._child;
    this._child = null;
    if (!child) {
      return;
    }
    try {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.write(serializeJsonLine({ command: IPC_COMMANDS.DISCONNECT }), "utf8");
        child.stdin.end();
      }
    } catch (_err) {
      // Ignore stdin write failure during shutdown
    }
    try {
      if (child.exitCode === null && !child.killed) {
        child.kill();
      }
    } catch (_err) {
      // Ignore process kill race
    }
  }
}

module.exports = {
  PythonIpcBridge,
  resolveBridgeScriptPath,
  resolvePackagedBridgeExecutable,
  resolvePythonExecutable,
};
