import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// GRC_API: where the FastAPI service runs while developing.
const api = process.env.GRC_API ?? "http://127.0.0.1:8005";

export default defineConfig({
  base: "/app/",
  plugins: [react()],
  build: { assetsInlineLimit: 0, chunkSizeWarningLimit: 700 },
  server: { port: 5173, proxy: { "/api": api, "/compliance": api, "/ui": api, "/openapi.json": api } },
  test: { environment: "jsdom", setupFiles: "src/test-setup.ts" },
});
