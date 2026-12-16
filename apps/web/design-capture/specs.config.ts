import { defineConfig } from "@playwright/test";
// Runs the repository's own record-page specs against the dev server and keeps each test's last frame.
export default defineConfig({
  testDir: "../tests",
  workers: 4,
  reporter: "line",
  outputDir: process.env.SHOTS_DIR ?? "/tmp/spec-shots",
  use: {
    baseURL: process.env.BASE ?? "http://127.0.0.1:4173",
    viewport: { width: Number(process.env.VW ?? 1728), height: Number(process.env.VH ?? 1080) },
    screenshot: "on",
    launchOptions: { executablePath: "/opt/pw-browsers/chromium" },
  },
});
