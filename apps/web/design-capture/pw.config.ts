import { defineConfig } from "@playwright/test";
export default defineConfig({ testDir: ".", workers: 4, use: { baseURL: process.env.BASE ?? "http://127.0.0.1:4173", deviceScaleFactor: 1, launchOptions: { executablePath: "/opt/pw-browsers/chromium" } }, reporter: "line" });
