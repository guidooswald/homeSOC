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

async function waitForHealth(timeoutMs = 120_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(HEALTH_URL);
      if (res.ok) return true;
    } catch {
      // Server still compiling/starting
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

const env = buildEnvWithCargo();
const children = [];
let shuttingDown = false;

function shutdown(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const child of children) {
    if (child && !child.killed) {
      try {
        if (process.platform === "win32" && child.pid) {
          spawn("taskkill", ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore" });
        } else {
          child.kill("SIGTERM");
        }
      } catch {
        // Ignore cleanup errors
      }
    }
  }
  setTimeout(() => process.exit(exitCode), 250);
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

console.log("[HomeSOC] Starting local web backend (homesoc-server)...");
const serverProc = spawn("cargo", ["run", "--bin", "homesoc-server"], {
  cwd: TAURI_DIR,
  env,
  stdio: "inherit",
});
children.push(serverProc);

serverProc.on("exit", (code) => {
  if (!shuttingDown) {
    console.error(`[HomeSOC] Backend exited unexpectedly with code ${code ?? 1}`);
    shutdown(code ?? 1);
  }
});

const ready = await waitForHealth();
if (!ready) {
  console.error("[HomeSOC] Timed out waiting for homesoc-server health check.");
  shutdown(1);
}

if (!shuttingDown) {
  console.log("");
  console.log("============================================================");
  console.log(`  HomeSOC Web Mode ready!`);
  console.log(`  Open in your browser:  ${UI_URL}`);
  console.log(`  Backend API listening: http://127.0.0.1:${API_PORT}`);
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
    if (!shuttingDown) {
      shutdown(code ?? 0);
    }
  });
}
