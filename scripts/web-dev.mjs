import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";

const ROOT = process.cwd();
const TAURI_DIR = path.join(ROOT, "src-tauri");
const API_PORT = Number(process.env.HOMESOC_PORT || 1421);
const HEALTH_URL = `http://127.0.0.1:${API_PORT}/api/health`;
const UI_URL = "http://127.0.0.1:1420";
const SHOULD_OPEN =
  process.argv.includes("--open") || process.env.HOMESOC_OPEN_BROWSER === "1";
const SERVER_BIN = path.join(
  TAURI_DIR,
  "target",
  "debug",
  process.platform === "win32" ? "homesoc-server.exe" : "homesoc-server"
);

function buildEnvWithCargo() {
  const cargoBin = path.join(os.homedir(), ".cargo", "bin");
  const currentPath = process.env.PATH || process.env.Path || "";
  const sep = process.platform === "win32" ? ";" : ":";
  const nextPath =
    fs.existsSync(cargoBin) && !currentPath.toLowerCase().includes(cargoBin.toLowerCase())
      ? `${cargoBin}${sep}${currentPath}`
      : currentPath;
  return {
    ...process.env,
    PATH: nextPath,
    Path: nextPath,
    HOMESOC_PORT: String(API_PORT),
  };
}

async function isUrlUp(url, timeoutMs = 1500) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    return res.ok;
  } catch {
    return false;
  }
}

async function waitForUrl(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await isUrlUp(url)) return true;
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

function openBrowser(url) {
  try {
    const proc =
      process.platform === "win32"
        ? spawn("cmd.exe", ["/c", "start", "", url], {
            stdio: "ignore",
            detached: true,
          })
        : spawn(process.platform === "darwin" ? "open" : "xdg-open", [url], {
            stdio: "ignore",
            detached: true,
          });
    proc.unref();
  } catch (err) {
    console.warn(
      `[HomeSOC] Could not auto-open browser: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }
}

function buildServer(env) {
  return new Promise((resolve, reject) => {
    const buildProc = spawn("cargo", ["build", "--bin", "homesoc-server"], {
      cwd: TAURI_DIR,
      env,
      stdio: "inherit",
    });
    buildProc.on("exit", (code, signal) => {
      if (code === 0) {
        resolve();
      } else {
        reject(
          new Error(
            signal
              ? `cargo build interrupted by ${signal}`
              : `cargo build failed with exit code ${code ?? 1}`
          )
        );
      }
    });
    buildProc.on("error", reject);
  });
}

const env = buildEnvWithCargo();
const children = [];
let shuttingDown = false;

let pendingExitCode = 0;

function allChildrenExited() {
  return children.every((c) => !c || c.exitCode !== null || c.signalCode !== null);
}

function shutdown(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  pendingExitCode = exitCode;

  if (allChildrenExited()) {
    process.exit(pendingExitCode);
  }

  // Give children ~800ms to exit cleanly from Ctrl+C / SIGTERM before forcing
  setTimeout(() => {
    for (const child of children) {
      if (child && child.exitCode === null && child.signalCode === null && child.pid) {
        try {
          if (process.platform === "win32") {
            spawn("taskkill", ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore" });
          } else {
            child.kill("SIGKILL");
          }
        } catch {
          // Ignore cleanup errors
        }
      }
    }
    setTimeout(() => process.exit(pendingExitCode), 100);
  }, 800);
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

const [apiUp, uiUp] = await Promise.all([isUrlUp(HEALTH_URL), isUrlUp(UI_URL)]);

if (apiUp && uiUp) {
  console.log(`[HomeSOC] Already running at ${UI_URL}`);
  if (SHOULD_OPEN) {
    openBrowser(UI_URL);
  }
  process.exit(0);
}

if (apiUp) {
  console.log(
    `[HomeSOC] Backend already running on port ${API_PORT}; starting Vite UI...`
  );
} else {
  console.log("[HomeSOC] Building local web backend (homesoc-server)...");
  try {
    await buildServer(env);
  } catch (err) {
    if (!shuttingDown) {
      console.error(`[HomeSOC] ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }

  if (!shuttingDown) {
    console.log("[HomeSOC] Starting local web backend...");
    const serverProc = spawn(SERVER_BIN, [], {
      cwd: TAURI_DIR,
      env,
      stdio: "inherit",
    });
    children.push(serverProc);

    serverProc.on("exit", (code) => {
      if (shuttingDown) {
        if (allChildrenExited()) process.exit(pendingExitCode);
        return;
      }
      if (code !== 0) {
        console.error(`[HomeSOC] Backend exited unexpectedly with code ${code ?? 1}`);
      }
      shutdown(code ?? 0);
    });

    const ready = await waitForUrl(HEALTH_URL);
    if (!ready && !shuttingDown) {
      console.error("[HomeSOC] Timed out waiting for homesoc-server health check.");
      shutdown(1);
    }
  }
}

if (!shuttingDown) {
  console.log("");
  console.log("============================================================");
  console.log("  HomeSOC Web Mode ready!");
  console.log(`  Open in your browser:  ${UI_URL}`);
  console.log(`  Backend API listening: http://127.0.0.1:${API_PORT}`);
  console.log("  Press Ctrl+C to stop cleanly.");
  console.log("============================================================");
  console.log("");

  const viteBin = path.join(ROOT, "node_modules", "vite", "bin", "vite.js");
  const viteProc = spawn(process.execPath, [viteBin], {
    cwd: ROOT,
    env,
    stdio: "inherit",
  });
  children.push(viteProc);

  viteProc.on("exit", (code) => {
    if (shuttingDown) {
      if (allChildrenExited()) process.exit(pendingExitCode);
      return;
    }
    shutdown(code ?? 0);
  });

  if (SHOULD_OPEN) {
    waitForUrl(UI_URL, 30_000).then((uiReady) => {
      if (uiReady && !shuttingDown) {
        openBrowser(UI_URL);
      }
    });
  }
}
