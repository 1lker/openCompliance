import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@astryxdesign/theme-neutral/fonts.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import App from "./App";
import { observeReadOnlyRefusals } from "./example-roles/readOnlyRefusals";
import "./ui/ui.css";
import "./ui/motion.css";
import "./ui/states/states.css";

const root = document.getElementById("root");

if (!root) throw new Error("Missing application root");

observeReadOnlyRefusals();

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
