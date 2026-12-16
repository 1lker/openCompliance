import { defineConfig } from "@playwright/test";
// Design captures (not part of the test suite): the dev server must run on 4173.
export default defineConfig({
  testDir: ".",
  workers: 3,
  reporter: "line",
  use: { baseURL: process.env.BASE_URL ?? "http://127.0.0.1:4173", trace: "off", launchOptions: { executablePath: "/opt/pw-browsers/chromium" } },
});
