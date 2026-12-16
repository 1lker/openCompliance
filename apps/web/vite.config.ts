import { readFileSync } from "node:fs";
import en from "./src/i18n/en.json";
import tr from "./src/i18n/tr.json";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [
    react(),
    {
      name: "cookie-banner",
      generateBundle() {
        const source = readFileSync(new URL("./embed.js", import.meta.url), "utf8")
          .replace("VISITOR_LABELS", JSON.stringify({ en: en.visitor, tr: tr.visitor }));
        this.emitFile({ type: "asset", fileName: "cookie-banner.js", source });
      },
    },
  ],
  server: {
    proxy: {
      "/api": process.env.OPEN_COMPLIANCE_API_URL
        ?? process.env.PORTABLE_COMPLIANCE_API_URL
        ?? "http://127.0.0.1:3000",
    },
  },
});
