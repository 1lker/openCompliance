import { defineConfig } from "@playwright/test";
// Sidebar captures (not part of the test suite): `BASE` names the dev server, 4173 by default.
export default defineConfig({ testDir: ".", testMatch: /sidebar\.capture\.ts/, workers: 2, use: { baseURL: process.env.BASE ?? "http://127.0.0.1:4173", launchOptions: { executablePath: "/opt/pw-browsers/chromium" } }, reporter: "line" });
