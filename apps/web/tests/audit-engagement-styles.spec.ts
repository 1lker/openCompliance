import { expect, test } from "@playwright/test";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// Audit engagements no longer own a module stylesheet; all layout and styling live in src/ui (LAYOUT-SPEC §7).

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const STYLESHEET = join(SRC, "audit-engagements", "audit-engagements.css");

test("audit engagements own no module stylesheet outside src/ui", () => {
  expect(existsSync(STYLESHEET)).toBe(false);
});
