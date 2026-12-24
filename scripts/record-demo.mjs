// Records the README's demo tour (docs/images/demo.gif).
//
// Needs: a running instance with the example workspace (APPROVAL_EXAMPLE=true, see
// docs/approval-example.md), the web app's packages (pnpm --dir apps/web install, with
// Playwright's Chromium) and ffmpeg on PATH.
//
//   node scripts/record-demo.mjs --base http://127.0.0.1:3000 [--out docs/images/demo.gif]
//
// The tour is the ordered SCENES list below: change, remove or add one scene without touching
// the others. Frames are taken one by one only while a scene is on show, so loading states and
// the sign-in page never reach the GIF. Every wait is for visible text; pauses are pacing only.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { chromium } = createRequire(join(root, "apps/web/package.json"))("@playwright/test");

const WIDTH = 1200;
const HEIGHT = 668;
const FPS = 10;
const seconds = (count) => Math.round(count * FPS);

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index > 0 && process.argv[index + 1] ? process.argv[index + 1] : fallback;
}
const base = option("base", "").replace(/\/$/, "");
const out = resolve(option("out", join(root, "docs/images/demo.gif")));
if (!base) {
  console.error("Usage: node scripts/record-demo.mjs --base http://127.0.0.1:<port> [--out docs/images/demo.gif]");
  process.exit(2);
}
if (spawnSync("ffmpeg", ["-version"]).status !== 0) {
  console.error("ffmpeg was not found on PATH. Install it (for example `brew install ffmpeg` or `apt install ffmpeg`) and run again.");
  process.exit(2);
}

// The quick start from README.md, typed out in the opening scene, and what Compose answers. The commands are read
// from README.md's first shell block under "## Quick start", so the tour types the release the README pins.
const README_QUICK_START = /^## Quick start\n[\s\S]*?```sh\n([\s\S]*?)```/m;
const INSTALL_COMMANDS = (() => {
  const block = readFileSync(join(root, "README.md"), "utf8").match(README_QUICK_START);
  if (!block) throw new Error("README.md has no shell block under \"## Quick start\".");
  return block[1].trim().split("\n");
})();
const INSTALL_OUTPUT = [
  " ✔ Network opencompliance_backend   Created",
  " ✔ Container opencompliance-db-1    Healthy",
  " ✔ Container opencompliance-app-1   Started",
  "Open http://127.0.0.1:3000",
];
const RING = `<svg width="44" height="44" viewBox="0 0 64 64"><path d="M51.41 27.16A20 20 0 1 1 36.84 12.59" fill="none" stroke="#f1efe8" stroke-width="9.5"/><circle cx="46.14" cy="17.86" r="6" fill="#6cc896"/></svg>`;
const CARD_STYLE = `
  * { box-sizing: border-box; margin: 0; }
  body { width: ${WIDTH}px; height: ${HEIGHT}px; overflow: hidden; background: #101116; color: #f4f4f5;
    font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; -webkit-font-smoothing: antialiased; }
  .card { position: absolute; left: 90px; right: 90px; top: 72px; }
  h1 { display: flex; align-items: center; gap: 14px; font-size: 46px; font-weight: 650; letter-spacing: -0.02em; }
  .lead { margin-top: 10px; font-size: 23px; color: #a1a1aa; }
  pre { margin-top: 34px; height: 340px; padding: 24px 28px; border-radius: 12px; border: 1px solid #2a2b33; background: #1a1b22;
    font: 17.5px/31px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #e4e4e7; white-space: pre; overflow: hidden; }
  .ok { color: #6cc896; } .note { color: #a1a1aa; }
  .foot { margin-top: 30px; font-size: 23px; color: #6cc896; }
  .middle { position: absolute; inset: 0; display: grid; place-content: center; text-align: center; gap: 14px; }
  .middle h1 { justify-content: center; font-size: 44px; } .middle p { font-size: 22px; color: #a1a1aa; }
`;

// The pointer and the caption are drawn into each page, because a headless browser shows no cursor.
function installOverlay() {
  // Both are popovers, so they stay above the app's own dialogs and drawers; this undoes a popover's default box.
  const TOP_LAYER = "inset:auto;margin:0;border:0;padding:0;background:transparent;overflow:visible;";
  const build = () => {
    if (document.getElementById("demo-pointer")) return;
    const pointer = document.createElement("div");
    pointer.id = "demo-pointer";
    pointer.innerHTML = '<svg width="22" height="26" viewBox="0 0 22 26"><path d="M2 2v19l5-4.6 3.4 7.6 3.2-1.4-3.4-7.5H17z" fill="#111" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    pointer.style.cssText = TOP_LAYER + "position:fixed;left:0;top:0;pointer-events:none";
    const caption = document.createElement("div");
    caption.id = "demo-caption";
    caption.style.cssText = TOP_LAYER + "position:fixed;left:50%;bottom:34px;transform:translateX(-50%);pointer-events:none;" +
      "padding:11px 22px;border-radius:12px;background:rgba(24,24,27,.94);color:#fff;white-space:nowrap;" +
      "font:600 22px/1.3 Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.25)";
    pointer.popover = "manual";
    caption.popover = "manual";
    document.documentElement.append(caption, pointer);
  };
  if (document.documentElement) build();
  document.addEventListener("DOMContentLoaded", build);
}

const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: { width: WIDTH, height: HEIGHT },
  deviceScaleFactor: 1,
  colorScheme: "light",
  reducedMotion: "reduce",
  timezoneId: "UTC",
});
await context.addInitScript(installOverlay);
const page = await context.newPage();
const frames = mkdtempSync(join(tmpdir(), "record-demo-"));
let frameCount = 0;
// Where the pointer waits when a page opens: beside the page title, over nothing that reacts to it.
const REST = { x: 640, y: 100 };
let pointer = { ...REST };
let captionText = "";

async function drawOverlay(showPointer = true) {
  await page.evaluate(
    ({ x, y, text, showPointer }) => {
      const pointerNode = document.getElementById("demo-pointer");
      const captionNode = document.getElementById("demo-caption");
      // Shown again on every frame: the popover shown last is the one on top.
      const show = (node, visible) => {
        if (node.matches(":popover-open")) node.hidePopover();
        if (visible) node.showPopover();
      };
      if (captionNode) {
        captionNode.textContent = text;
        show(captionNode, Boolean(text));
      }
      if (pointerNode) {
        pointerNode.style.transform = `translate(${x - 2}px, ${y - 2}px)`;
        show(pointerNode, showPointer);
      }
    },
    { ...pointer, text: captionText, showPointer },
  );
}
async function frame(showPointer = true) {
  await drawOverlay(showPointer);
  frameCount += 1;
  await page.screenshot({ path: join(frames, `${String(frameCount).padStart(5, "0")}.png`) });
}
async function hold(count, showPointer = true) {
  for (let index = 0; index < count; index += 1) await frame(showPointer);
}
/** Glides the pointer to a point over `count` frames, easing in and out. */
async function glide(x, y, count = seconds(1.2)) {
  const from = { ...pointer };
  for (let index = 1; index <= count; index += 1) {
    const t = index / count;
    const eased = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
    pointer = { x: from.x + (x - from.x) * eased, y: from.y + (y - from.y) * eased };
    await page.mouse.move(pointer.x, pointer.y);
    await frame();
  }
}
async function centreOf(locator) {
  await locator.waitFor({ state: "visible" });
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
}
async function glideTo(locator, count) {
  const { x, y } = await centreOf(locator);
  await glide(x, y, count);
}
async function caption(text) {
  captionText = text;
}
/** Opens a page of the app and returns once `ready` is on screen; nothing is recorded meanwhile. */
async function open(path, ready) {
  await page.goto(base + path);
  await ready().waitFor({ state: "visible", timeout: 30_000 });
  await page.waitForLoadState("networkidle").catch(() => {});
  pointer = { ...REST };
  await page.mouse.move(pointer.x, pointer.y);
}
async function showCard(body) {
  // Reviewed: the card is built from the constants above, nothing from outside.
  await page.setContent(`<!doctype html><html><head><style>${CARD_STYLE}</style></head><body>${body}</body></html>`); // nosemgrep
}
const escapeHtml = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;");

async function signIn() {
  await page.goto(`${base}/`);
  await page.getByRole("button", { name: /ilker/i }).first().click();
  await page.getByText("Next audit").first().waitFor({ state: "visible", timeout: 30_000 });
}

// The tour, in order. Each scene shows one thing and leaves the page ready for nothing in particular:
// the next scene opens its own page.
const SCENES = [
  async function install() {
    await caption("");
    const card = (terminal) =>
      `<div class="card"><h1>${RING}Open Compliance</h1><p class="lead">Self-hosted compliance automation, installed with Docker Compose.</p>` +
      `<pre id="terminal">${terminal}</pre><p class="foot">Live demo: compliance.secoa.ai</p></div>`;
    await showCard(card(""));
    const setTerminal = (html) => page.evaluate((value) => { document.getElementById("terminal").innerHTML = value; }, html);
    let done = "";
    for (const command of INSTALL_COMMANDS) {
      for (let typed = 0; typed <= command.length; typed += 5) {
        await setTerminal(`${done}<span class="note">$</span> ${escapeHtml(command.slice(0, typed))}▍`);
        await frame(false);
      }
      done += `<span class="note">$</span> ${escapeHtml(command)}\n`;
      await setTerminal(`${done}<span class="note">$</span> ▍`);
      await hold(seconds(0.4), false);
    }
    for (const line of INSTALL_OUTPUT) {
      const mark = line.startsWith(" ✔") ? `<span class="ok"> ✔</span>${escapeHtml(line.slice(2))}` : `<span class="note">${escapeHtml(line)}</span>`;
      done += `${mark}\n`;
      await setTerminal(done);
      await hold(seconds(0.5), false);
    }
    await hold(seconds(1.5), false);
  },

  async function home() {
    await signIn();
    await open("/", () => page.getByText("Next audit").first());
    await caption("Home: what needs attention, next audit, check results");
    await hold(seconds(1.5));
    await glideTo(page.getByText("Next audit").first());
    await hold(seconds(1));
    await glideTo(page.getByRole("heading", { name: "Tests", exact: true }));
    await hold(seconds(1));
    await glideTo(page.getByText("Needs attention").first());
    await hold(seconds(1.5));
  },

  async function frameworks() {
    await open("/frameworks", () => page.getByRole("heading", { name: "Frameworks", exact: true }));
    await caption("30 frameworks: preview one before you add it");
    await hold(seconds(1.5));
    await glideTo(page.getByText("ISO/IEC 27001").first());
    await hold(seconds(1));
    await page.getByRole("button", { name: /^Security\b/, expanded: false }).click();
    await glideTo(page.getByRole("button", { name: "NIS2 Directive and Implementing Regulation", exact: true }), seconds(1.5));
    await hold(seconds(1.2));
  },

  async function frameworkPreview() {
    await page.getByRole("button", { name: "NIS2 Directive and Implementing Regulation", exact: true }).click();
    await page.getByRole("heading", { name: "Requirements preview" }).waitFor({ state: "visible" });
    await page.getByText(/^ART-20/).first().waitFor({ state: "visible", timeout: 30_000 });
    await caption("NIS2: every requirement, before you activate it");
    await hold(seconds(2));
    await glideTo(page.getByRole("heading", { name: "Requirements preview" }), seconds(1.5));
    await hold(seconds(2.5));
  },

  async function controls() {
    await open("/controls", () => page.getByText("Needs attention").first());
    await caption("Controls mapped across SOC 2, ISO 27001 and GDPR");
    await hold(seconds(1.5));
    await glideTo(page.getByText("Independent approval of production changes").first());
    await hold(seconds(1.5));
    await glideTo(page.getByText("Vulnerability management").first());
    await hold(seconds(2.5));
  },

  async function connectors() {
    const working = page.getByRole("button", { name: /^Working\b/, expanded: false });
    await open("/connectors", () => working);
    await working.click();
    // The page's total also counts file imports, so it differs from the README's count; the tour leaves it out.
    await page.getByRole("status").filter({ hasText: /^\d+ connectors$/ }).evaluate((total) => { total.style.visibility = "hidden"; });
    await caption("Connectors collect evidence on a schedule");
    await hold(seconds(2));
    await glideTo(page.getByRole("link", { name: "AWS", exact: true }), seconds(1.5));
    await hold(seconds(1.5));
  },

  async function awsTests() {
    await page.getByRole("link", { name: "AWS", exact: true }).click();
    await page.getByText("Example data").first().waitFor({ state: "visible", timeout: 30_000 });
    await page.getByText(/\d+ tests/).first().waitFor({ state: "visible" });
    await page.waitForLoadState("networkidle").catch(() => {});
    await caption("Each connector runs read-only tests");
    await hold(seconds(2));
    await glideTo(page.getByText(/\d+ tests/).first(), seconds(1.5));
    await hold(seconds(1));
    await glide(pointer.x + 60, pointer.y + 150, seconds(1.5));
    await hold(seconds(2));
  },

  async function evidence() {
    await open("/evidence", () => page.getByRole("heading", { name: "Evidence", exact: true }));
    const check = page.getByRole("link", { name: /DocumentDB clusters encrypted at rest/ }).first();
    await check.waitFor({ state: "visible" });
    await caption("Evidence: every check with its rule and observations");
    await hold(seconds(1.5));
    await glideTo(check);
    await check.click();
    await page.getByRole("heading", { name: /DocumentDB clusters encrypted at rest/ }).waitFor({ state: "visible" });
    await hold(seconds(2));
    await glideTo(page.getByText("Observations", { exact: true }).first(), seconds(1.5));
    await hold(seconds(2.5));
  },

  async function trustCenter() {
    await open("/trust/approval-example", () => page.getByText("Published documents"));
    await caption("A public Trust Center for your customers");
    await hold(seconds(2));
    await glideTo(page.getByText("Published documents"), seconds(1.5));
    await hold(seconds(1));
    await glideTo(page.getByRole("button", { name: "Request access", exact: true }), seconds(1.5));
    await hold(seconds(2));
  },

  async function tryIt() {
    await caption("");
    await showCard(`<div class="middle"><h1>${RING}Try it: compliance.secoa.ai</h1><p>github.com/1lker/openCompliance · Apache 2.0</p></div>`);
    await hold(seconds(4), false);
  },
];

try {
  for (const scene of SCENES) {
    const first = frameCount;
    await scene();
    console.log(`${scene.name}: ${frameCount - first} frames`);
  }
} catch (error) {
  rmSync(frames, { recursive: true, force: true });
  throw error;
} finally {
  await browser.close();
}

// One palette for the whole tour, then the GIF. Unchanged areas are not stored again per frame.
const palette = join(frames, "palette.png");
const input = ["-framerate", String(FPS), "-i", join(frames, "%05d.png")];
execFileSync("ffmpeg", ["-v", "error", "-y", ...input, "-vf", "palettegen=stats_mode=diff", palette]);
execFileSync("ffmpeg", ["-v", "error", "-y", ...input, "-i", palette, "-lavfi", "paletteuse=dither=none:diff_mode=rectangle", out]);
rmSync(frames, { recursive: true, force: true });
console.log(`${out}: ${frameCount} frames, ${(frameCount / FPS).toFixed(1)} s, ${(statSync(out).size / 1e6).toFixed(2)} MB`);
