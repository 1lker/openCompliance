import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/inter/opsz.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import { I18nextProvider } from "react-i18next";
import { i18n } from "./i18n";
import App from "./App";
import { observeReadOnlyRefusals } from "./example-roles/readOnlyRefusals";
import { revealScrollbarsWhileScrolling } from "./ui/scrollbars";
import "./ui/ui.css";
import "./ui/motion.css";
import "./ui/states/states.css";

const root = document.getElementById("root");

if (!root) throw new Error("Missing application root");

observeReadOnlyRefusals();
revealScrollbarsWhileScrolling();

createRoot(root).render(
  <StrictMode>
    <I18nextProvider i18n={i18n}>
      <App />
    </I18nextProvider>
  </StrictMode>,
);
