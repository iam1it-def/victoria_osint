import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // The SPA talks to a same-origin /api path in every mode: the web deployment puts a
    // reverse proxy here, and the Tauri build points it at the loopback sidecar. Keeping
    // the origin uniform means no CORS special-casing and no baked-in API host.
    proxy: {
      "/api": {
        target: process.env.VICTORIA_API_URL ?? "http://127.0.0.1:8000",
        changeOrigin: true,
        ws: true,
        rewrite: (p) => p.replace(/^\/api/, ""),
      },
    },
  },
  build: { outDir: "dist", sourcemap: true },
});
