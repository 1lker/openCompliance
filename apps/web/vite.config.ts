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
  build: {
    // The tab icons and the font files stay files under /assets: the app's content security policy takes images and
    // fonts from its own origin only, so an icon inlined into index.html or a small font subset inlined into the
    // stylesheet as a data: address would be refused.
    assetsInlineLimit: (file) => (file.includes("/src/ui/brand/") || /\.(woff2?|ttf|otf)$/.test(file) ? false : undefined),
  },
  server: {
    proxy: {
      "/api": process.env.OPEN_COMPLIANCE_API_URL
        ?? process.env.PORTABLE_COMPLIANCE_API_URL
        ?? "http://127.0.0.1:3000",
    },
  },
});
