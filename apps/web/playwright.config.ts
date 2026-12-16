import { defineConfig } from "@playwright/test";

const localOrigin = "http://127.0.0.1:4173";
const externalOrigin = process.env.OPEN_COMPLIANCE_BASE_URL ?? process.env.PORTABLE_COMPLIANCE_BASE_URL;
const browsers = ["chromium", "webkit"] as const;
const viewports = [
  { width: 360, height: 800 },
  { width: 768, height: 1024 },
  { width: 1440, height: 1000 },
];
// Chromium at 1440 px runs every test. Other projects run only tests matching their tags:
// @narrow (+ chromium-360), @tablet (+ chromium-768), @webkit (+ webkit-1440), @matrix (all six). See AGENTS.md.
const projectGrep: Record<string, RegExp | undefined> = {
  "chromium-360": /@(matrix|narrow)\b/,
  "chromium-768": /@(matrix|tablet)\b/,
  "webkit-360": /@matrix\b/,
  "webkit-768": /@matrix\b/,
  "webkit-1440": /@(matrix|webkit)\b/,
};

export default defineConfig({
  testDir: "./tests",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  workers: 2,
  // Hosted CI runners run four browsers on four cores, and several long flows finish in 15 to 25 s
  // locally but pass 30 s there. Give them room in CI; a real hang still fails.
  timeout: process.env.CI ? 60_000 : 30_000,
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
    viewports.map((viewport) => {
      const name = `${browserName}-${viewport.width}`;
      const grep = projectGrep[name];
      return {
        name,
        use: { browserName, viewport },
        ...(grep ? { grep } : {}),
      };
    }),
  ),
});
