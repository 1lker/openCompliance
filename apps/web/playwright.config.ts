import { defineConfig } from "@playwright/test";

const localOrigin = "http://127.0.0.1:4173";
const externalOrigin = process.env.OPEN_COMPLIANCE_BASE_URL ?? process.env.PORTABLE_COMPLIANCE_BASE_URL;
const browsers = ["chromium", "webkit"] as const;
const viewports = [
  { width: 360, height: 800 },
  { width: 768, height: 1024 },
  { width: 1440, height: 1000 },
];

export default defineConfig({
  testDir: "./tests",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  workers: 2,
  use: { baseURL: externalOrigin ?? localOrigin, trace: "retain-on-failure" },
  // The specs assert exact network read counts. The Vite dev server runs every effect twice under
  // React Strict Mode, so serve the production build, as Compose does for the hosted checks.
  webServer: externalOrigin
    ? undefined
    : {
      command: "pnpm exec vite build && pnpm exec vite preview --host 127.0.0.1 --port 4173 --strictPort",
      url: localOrigin,
    },
  projects: browsers.flatMap((browserName) =>
    viewports.map((viewport) => ({
      name: `${browserName}-${viewport.width}`,
      use: { browserName, viewport },
      // Chromium at 1440 px runs every test; the other projects run only the tests tagged @matrix (see AGENTS.md).
      ...(browserName === "chromium" && viewport.width === 1440 ? {} : { grep: /@matrix/ }),
    })),
  ),
});
