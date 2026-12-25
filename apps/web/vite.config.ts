import { createReadStream, existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { posix } from "node:path";
import { fileURLToPath } from "node:url";
import { pickEnglishSource } from "./src/i18n/englishSource";
import { PUBLIC_NAMESPACES, ROOT_NAMESPACE } from "./src/i18n/publicNamespaces";
import en from "./src/i18n/en.json";
import tr from "./src/i18n/tr.json";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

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

/** The file a catalogue is packed in: a language's public words, or the rest of them. Null for any other module. */
function wordsChunk(id: string): string | null {
  const [, locale, namespace = ROOT_NAMESPACE] = /\/src\/i18n\/([^/]+?)(?:\/([^/]+))?\.json$/.exec(id) ?? [];
  if (!locale) return null;
  return PUBLIC_NAMESPACES.has(namespace) ? `words-public-${locale}` : `words-${locale}`;
}

const ENGLISH_SOURCE_ID = "virtual:english-source";

/** Serves the few English messages every language needs (`ENGLISH_SOURCE`) as a module of their own. */
function englishSource(): Plugin {
  return {
    name: "english-source",
    resolveId: (id) => (id === ENGLISH_SOURCE_ID ? `\0${id}` : null),
    load(id) {
      if (id !== `\0${ENGLISH_SOURCE_ID}`) return null;
      const messages = pickEnglishSource((namespace) => {
        const file = fileURLToPath(new URL(`./src/i18n/en/${namespace}.json`, import.meta.url));
        this.addWatchFile(file);
        return JSON.parse(readFileSync(file, "utf8"));
      });
      return `export default ${JSON.stringify(messages)};`;
    },
  };
}

/** The one stylesheet of `src/ui/styles.ts`, whose order decides which rule wins, so the build must not split it. */
function firstStyles(id: string, context: { getModuleInfo: (id: string) => { importers: string[] } | null }): string | null {
  if (!id.endsWith(".css")) return null;
  return context.getModuleInfo(id)?.importers.some((importer) => importer.endsWith("/src/ui/styles.ts")) ? "styles" : null;
}

/** Fails the build when the first page of the app or of the Trust Center imports a stylesheet `styles.ts` does not list. */
function checkFirstStyles(): Plugin {
  return {
    name: "first-styles",
    apply: "build",
    buildEnd(failure) {
      if (failure) return;
      const webRoot = fileURLToPath(new URL(".", import.meta.url));
      const missing: string[] = [];
      const seen = new Set<string>();
      const queue = [...this.getModuleIds()].filter((id) => /\/src\/(?:App|PublicApp)\.tsx$/.test(id));
      for (let id = queue.pop(); id; id = queue.pop()) {
        if (seen.has(id)) continue;
        seen.add(id);
        if (id.endsWith(".css") && !firstStyles(id, this)) missing.push(posix.relative(webRoot, id));
        queue.push(...(this.getModuleInfo(id)?.importedIds ?? []));
      }
      if (missing.length > 0) {
        this.error(`The first page now loads ${missing.join(", ")}, which src/ui/styles.ts does not list. Import it there: `
          + "after every stylesheet whose rules it overrides, and before motion.css and states/states.css.");
      }
    },
  };
}

/**
 * The files the workspace app starts from: its page and all it imports, and the file its screens share, as `index.html`
 * names them for `main.tsx`.
 */
function workspaceFiles(): Plugin {
  return {
    name: "workspace-files",
    transformIndexHtml: {
      order: "post",
      handler(html, { bundle }) {
        if (!bundle) return;
        const app = Object.values(bundle).find((file) => file.type === "chunk" && file.moduleIds.some((id) => WORKSPACE_ROOT.test(id)));
        if (app?.type !== "chunk") throw new Error("The build has no file for src/App.tsx");
        const files = new Set([app.fileName]);
        for (const name of files) {
          const file = bundle[name];
          if (file?.type === "chunk") file.imports.forEach((imported) => files.add(imported));
        }
        const visitors = Object.values(bundle).filter((file) => file.type === "chunk" && file.imports.includes(app.fileName)
          && file.moduleIds.some((id) => VISITOR_ENTRIES.test(id)));
        if (visitors.length > 0) {
          throw new Error(`A visitor's page would load the whole workspace app: ${visitors.map((file) => file.fileName).join(", ")} `
            + "imports something of it. Add what it needs to COMMON_ROOTS.");
        }
        // What `index.html` asks for itself is already on its way.
        const content = [...files].filter((name) => !html.includes(`/${name}"`)).join(" ");
        // Nearly every screen needs this one, and it would be asked for only once the workspace has run.
        const screens = Object.values(bundle).find((file) => file.type === "chunk" && file.name === SCREENS_FILE);
        if (!screens) throw new Error("The build has no file for what the screens share");
        return [
          { tag: "meta", attrs: { name: "workspace-files", content }, injectTo: "head" },
          { tag: "meta", attrs: { name: "screen-files", content: screens.fileName }, injectTo: "head" },
        ];
      },
    },
  };
}

/**
 * What the public Trust Center draws with, and all it imports, in one file: the workspace needs nearly all of it too,
 * and a visitor on a slow line asks for one file instead of a hundred small ones. `PublicApp.tsx` stays out, because
 * the workspace loads this file as well and must not run the visitor's page.
 */
const SHARED_ROOTS = /\/src\/(?:routes\/(?:PublicPageRoot|publicTrustCenterRoutes)|trust-center\/public\/PublicTrustCenterPage)\.tsx$/;
/** What else a visitor's page and the workspace both use, kept out of the file above so the first paint does not wait for it. */
const COMMON_ROOTS = [
  /\/src\/(?:data\/queryClient|example-roles\/readOnlyRefusals|shared\/(?:newVersion|unsavedChanges))\.ts$/,
  /\/src\/routes\/screens\/PublicTrustCenter(?:Access)?Screen\.tsx$/,
  /\/src\/trust-center\/public\/PublicTrustCenterSkeleton\.tsx$/,
  /\/node_modules\/@tanstack\/react-router\//,
];
/** The files a visitor of a public Trust Center starts from. */
const VISITOR_ENTRIES = /\/src\/(?:main|PublicApp)\.tsx$/;
/**
 * The same for the workspace: all its first page imports, whichever screen it opens. A visitor's page must import
 * nothing of it, which `workspaceFiles` checks.
 */
const WORKSPACE_ROOT = /\/src\/App\.tsx$/;
/** Astryx asks for this on every page as it starts, a visitor's too, so nothing of the workspace or its screens may come with it. */
const TOASTS_ROOT = /\/@astryxdesign\/core\/dist\/Toast\/ToastViewport\.js$/;
/**
 * What many screens use and the first page does not, in one file: it is fetched as soon as the workspace's own
 * files are there, and every later screen asks only for the few files of its own.
 */
const SCREENS_FILE = "screens";
/** How many files must share a module before it goes into the screens' file; fewer would load code most people never use. */
const SCREENS_SHARING = 12;
/** Which group a module goes to when two would take it: the first page's files are filled first. */
const FIRST_PAGE = 2;
const SCREENS = 1;

const changelogFile = fileURLToPath(new URL("../../CHANGELOG.md", import.meta.url));

export default defineConfig({
  plugins: [
    react(),
    englishSource(),
    checkFirstStyles(),
    workspaceFiles(),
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
      // Full changelog in the Help menu. The Dockerfile copies the file itself, because the web stage holds only this folder.
      name: "changelog",
      configureServer(server) {
        server.middlewares.use("/changelog.md", (_, response) => void createReadStream(changelogFile).pipe(response));
      },
      generateBundle() {
        if (existsSync(changelogFile)) this.emitFile({ type: "asset", fileName: "changelog.md", source: readFileSync(changelogFile) });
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
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { priority: FIRST_PAGE, name: firstStyles, debugName: "styles" },
            { priority: FIRST_PAGE, name: wordsChunk, debugName: "words" },
            { priority: FIRST_PAGE, name: "shared", test: SHARED_ROOTS },
            { priority: FIRST_PAGE, name: "common", test: (id) => COMMON_ROOTS.some((root) => root.test(id)) },
            { priority: FIRST_PAGE, name: "toasts", test: TOASTS_ROOT },
            { priority: FIRST_PAGE, name: "workspace", test: WORKSPACE_ROOT },
            { priority: SCREENS, name: SCREENS_FILE, minShareCount: SCREENS_SHARING, test: /\.tsx?$|\.m?js$/ },
          ],
        },
      },
    },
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
