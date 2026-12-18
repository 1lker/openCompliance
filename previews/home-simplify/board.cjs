// Usage: node board.cjs [pairs]  ("pairs" writes the before|after pairs instead of the option boards; run in the folder that holds before/, home-a..c/, conn-a..b/). Writes the four comparison boards.
const { createRequire } = require("module");
const path = require("path");
const { chromium } = createRequire(process.env.WEB_PACKAGE_JSON || path.resolve(__dirname, "package.json"))("@playwright/test");
const D = process.cwd();
const pairs = [
  { out: "pair-home-1440.png", dir: "row", w: 660, file: "home-attention-1440.png", panels: [["before", "Before"], ["after", "After"]] },
  { out: "pair-home-360.png", dir: "row", w: 312, file: "home-attention-360.png", panels: [["before", "Before"], ["after", "After"]] },
  { out: "pair-connectors-1440.png", dir: "column", w: 1126, file: "connectors-top-1440.png", panels: [["before", "Before"], ["after", "After"]] },
  { out: "pair-connectors-360.png", dir: "row", w: 312, file: "connectors-top-360.png", panels: [["before", "Before"], ["after", "After"]] },
];
const boards = [
  { out: "board-home-1440.png", dir: "column", w: 692, file: "home-failed-1440.png", panels: [
    ["before", "Before (main)"], ["home-a", "A: short resource name, full title"], ["home-b", "B: A plus relative time"], ["home-c", "C: B without the provider name"]] },
  { out: "board-home-360.png", dir: "row", w: 310, file: "home-failed-360.png", panels: [
    ["before", "Before (main)"], ["home-a", "A: short resource name"], ["home-b", "B: A plus relative time"], ["home-c", "C: B without provider"]] },
  { out: "board-connectors-1440.png", dir: "column", w: 1126, file: "connectors-top-1440.png", panels: [
    ["before", "Before (main)"], ["conn-a", "A: fewer facts on the meta line"], ["conn-b", "B: A with the last run as relative time at the end"]] },
  { out: "board-connectors-360.png", dir: "row", w: 312, maxH: 596, file: "connectors-top-360.png", panels: [
    ["before", "Before (main)"], ["conn-a", "A: fewer facts"], ["conn-b", "B: A, relative time at the end"]] },
];
(async () => {
  const browser = await chromium.launch();
  const SCALE = Number(process.env.BOARD_SCALE || 2);
  for (const b of process.argv[2] === "pairs" ? pairs : boards) {
    const page = await browser.newPage({ viewport: { width: 1400, height: 800 }, deviceScaleFactor: SCALE });
    const html = `<body style="margin:0;background:#fff;font:600 15px/1.3 -apple-system,Helvetica,Arial,sans-serif;color:#111">
      <div id="b" style="display:inline-flex;flex-direction:${b.dir};gap:28px;padding:24px;background:#fff;align-items:flex-start">
      ${b.panels.map(([d, label]) => `<figure style="margin:0"><figcaption style="margin:0 0 8px">${label}</figcaption>
        <div style="width:${b.w}px;${b.maxH ? `max-height:${b.maxH}px;overflow:hidden;` : ""}border:1px solid #d0d0d0"><img src="file://${D}/${d}/${b.file}" style="display:block;width:100%"></div></figure>`).join("")}
      </div></body>`;
    require("fs").writeFileSync(`${D}/.board.html`, html);
    await page.goto(`file://${D}/.board.html`, { waitUntil: "load" });
    await page.locator("#b").screenshot({ path: `${D}/${b.out}` });
    console.log("board", b.out);
    await page.close();
  }
  await browser.close();
  require("fs").rmSync(`${D}/.board.html`, { force: true });
})();
