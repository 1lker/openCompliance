import "@astryxdesign/theme-neutral/fonts.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import "../motion.css";
import "../states/states.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { loadFirstLanguage } from "../../i18n";

const root = document.getElementById("root");

if (!root) throw new Error("Missing gallery root");

async function start(container: HTMLElement) {
  await loadFirstLanguage("all");
  const { default: Gallery } = await import("./Gallery");
  createRoot(container).render(
    <StrictMode>
      <Gallery />
    </StrictMode>,
  );
}

void start(root);
