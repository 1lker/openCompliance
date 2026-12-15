import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": process.env.OPEN_COMPLIANCE_API_URL
        ?? process.env.PORTABLE_COMPLIANCE_API_URL
        ?? "http://127.0.0.1:3000",
    },
  },
});
