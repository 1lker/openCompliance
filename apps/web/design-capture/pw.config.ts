import { defineConfig } from "@playwright/test";
export default defineConfig({ testDir: ".", testMatch: /sidebar\.capture\.ts/, workers: 2, use: { baseURL: process.env.BASE ?? "http://127.0.0.1:4173", launchOptions: { executablePath: "/opt/pw-browsers/chromium" } }, reporter: "line" });
