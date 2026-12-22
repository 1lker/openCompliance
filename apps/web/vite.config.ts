import { createReadStream, readdirSync, readFileSync, statSync } from "node:fs";
import { posix } from "node:path";
import { fileURLToPath } from "node:url";
import en from "./src/i18n/en.json";
import tr from "./src/i18n/tr.json";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

/**
 * PDF.js's own resource folders the file preview reads: fonts PDFs name but do not embed, character maps, image
 * decoders, colour profiles.
 */
const PDFJS_RESOURCE_FOLDERS = ["cmaps", "standard_fonts", "wasm", "iccs"] as const;
/**
 * Of the decoders, only the plain JavaScript ones (`*_nowasm_fallback.js`, for JPEG 2000 and JBIG2/CCITT scans) and
 * their licences ship. The content security policy does not let the page compile WebAssembly, and PDF.js's script
 * engine for scripts inside PDFs stays off.
 */
const PDFJS_UNUSED_FILES = /\.wasm$|^quickjs-eval\./;
const pdfjsRoot = new URL("./node_modules/pdfjs-dist/", import.meta.url);
const pdfjsVersion = (JSON.parse(readFileSync(new URL("package.json", pdfjsRoot), "utf8")) as { version: string }).version;
/** Where the file preview reads them, under the library's version; must match `RESOURCE_BASE` in `src/ui/preview/pdfDocument.ts`. */
const pdfjsResourceBase = `assets/pdfjs-${pdfjsVersion}`;

function pdfjsResourceFiles(): { folder: string; name: string; path: string }[] {
  return PDFJS_RESOURCE_FOLDERS.flatMap((folder) => {
    const directory = new URL(`${folder}/`, pdfjsRoot);
    return readdirSync(directory)
      .filter((name) => !PDFJS_UNUSED_FILES.test(name) && statSync(new URL(name, directory)).isFile())
      .map((name) => ({ folder, name, path: fileURLToPath(new URL(name, directory)) }));
  });
}

export default defineConfig({
  plugins: [
    react(),
    {
      // The PDF preview loads these files itself while it reads a PDF. They are served from the app's own /assets,
      // never a CDN: a self-hosted server may have no internet access, and the content security policy allows the
      // app's own origin only.
      name: "pdfjs-resources",
      configureServer(server) {
        const files = new Map(pdfjsResourceFiles().map((file) => [`/${pdfjsResourceBase}/${file.folder}/${file.name}`, file.path]));
        server.middlewares.use((request, response, next) => {
          const path = files.get((request.url ?? "").split("?")[0] ?? "");
          if (!path) return next();
          createReadStream(path)
            .on("error", () => {
              response.statusCode = 404;
              response.end();
            })
            .pipe(response);
        });
      },
      generateBundle() {
        for (const file of pdfjsResourceFiles()) {
          this.emitFile({ type: "asset", fileName: posix.join(pdfjsResourceBase, file.folder, file.name), source: readFileSync(file.path) });
        }
      },
    },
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
