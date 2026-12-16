import "@astryxdesign/theme-neutral/fonts.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import "../motion.css";
import "../states/states.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import Gallery from "./Gallery";

const root = document.getElementById("root");

if (!root) throw new Error("Missing gallery root");

createRoot(root).render(
  <StrictMode>
    <Gallery />
  </StrictMode>,
);
