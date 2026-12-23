import { defineConfig } from "@playwright/test";

const localOrigin = "http://127.0.0.1:4173";
const externalOrigin = process.env.OPEN_COMPLIANCE_BASE_URL ?? process.env.PORTABLE_COMPLIANCE_BASE_URL;
// The browser tests cover the critical journeys only, in Chromium. `chromium-1440` runs every test;
// `chromium-360` runs the few tagged @narrow, a phone-width smoke of the same journeys.
const projects = [
  { name: "chromium-1440", use: { browserName: "chromium" as const, viewport: { width: 1440, height: 1000 } } },
  {
    name: "chromium-360",
    use: { browserName: "chromium" as const, viewport: { width: 360, height: 800 } },
    grep: /@narrow\b/,
  },
];

export default defineConfig({
  testDir: "./tests",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  workers: 2,
  // Hosted CI runners run four browsers on four cores, and several long flows finish in 15 to 25 s
  // locally but pass 30 s there. Give them room in CI; a real hang still fails.
  timeout: process.env.CI ? 60_000 : 30_000,
  // Times show in the viewer's zone (DESIGN.md, dates): the specs assert times as a viewer in UTC reads them, on any
  // machine. A test that checks another zone sets its own `timezoneId`.
  // Recording a trace of every test costs up to a third of the run; run a failing test again with `--trace on`.
  use: { baseURL: externalOrigin ?? localOrigin, trace: "off", timezoneId: "UTC" },
  // The specs assert exact network read counts. The Vite dev server runs every effect twice under
  // React Strict Mode, so serve the production build, as Compose does for the hosted checks.
  webServer: externalOrigin
    ? undefined
    : {
      command: "pnpm exec vite build && pnpm exec vite preview --host 127.0.0.1 --port 4173 --strictPort",
      url: localOrigin,
    },
  projects,
});
