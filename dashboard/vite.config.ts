import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  // GitHub project pages are served from /Vigil/; local dev and other hosts stay at /.
  base: process.env.GITHUB_PAGES ? "/Vigil/" : "/",
  plugins: [react()],
  server: {
    port: 5176,
    proxy: {
      "/api": "http://127.0.0.1:8792",
      "/health": "http://127.0.0.1:8792"
    }
  }
});
