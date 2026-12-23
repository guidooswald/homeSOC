import { execSync } from "node:child_process";
import fs from "node:fs";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

function gitValue(cmd: string, fallback: string): string {
  try {
    const val = execSync(cmd, { stdio: ["ignore", "pipe", "ignore"] })
      .toString()
      .trim();
    return val || fallback;
  } catch {
    return fallback;
  }
}

const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")) as { version?: string };
const appVersion = pkg.version ?? "0.2.0";
const buildNumber = gitValue("git rev-list --count HEAD", "0");
const buildHash = gitValue("git rev-parse --short HEAD", "dev");

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
    __BUILD_NUMBER__: JSON.stringify(buildNumber),
    __BUILD_HASH__: JSON.stringify(buildHash),
  },
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:1421",
        changeOrigin: false,
      },
    },
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
});
