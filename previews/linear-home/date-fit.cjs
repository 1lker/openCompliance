// Does any My work cell's text run past its grid column? Usage: node date-fit.cjs <base-url> [locale] [width]
const { createRequire } = require("module");
const path = require("path");
const req = createRequire(process.env.WEB_PACKAGE_JSON || path.join(process.env.HOME, "openCompliance/apps/web/package.json"));
const { chromium } = req("@playwright/test");
const [BASE, LOCALE = "tr-TR", WIDTH = "1440"] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: Number(WIDTH), height: 900 }, locale: LOCALE });
  const page = await ctx.newPage();
  await page.goto(BASE + "/");
  await page.getByText(/Operator|Yönetici/).first().click({ timeout: 20000 });
  await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 30000 });
  await page.waitForLoadState("networkidle").catch(() => {});
  await page.waitForTimeout(1500);
  await page.goto(BASE + "/my-work");
  await page.waitForLoadState("networkidle").catch(() => {});
  await page.waitForTimeout(1500);
  // Each row is a grid; the kind, date and owner cells sit in its tracks 2-4. A cell spills when its text runs
  // past its track's right edge (or into the next track's start).
  const result = await page.evaluate(() => {
    const rows = [...document.querySelectorAll(".work-list .oc-list-row-head")];
    const worst = {};
    let template = "";
    for (const row of rows) {
      const st = getComputedStyle(row);
      template = st.gridTemplateColumns;
      const tracks = st.gridTemplateColumns.split(" ").map(parseFloat);
      const gap = parseFloat(st.columnGap) || 0;
      const left = row.getBoundingClientRect().left + parseFloat(st.paddingLeft);
      const edges = []; let x = left;
      for (const t of tracks) { edges.push([x, x + t]); x += t + gap; }
      for (const [cls, track] of [["work-kind", 1], ["work-date", 2], ["work-owner", 3]]) {
        const cell = row.querySelector(`.${cls}`);
        if (!cell || !edges[track]) continue;
        let right = -Infinity; let leftmost = Infinity;
        const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
        for (let n = walker.nextNode(); n; n = walker.nextNode()) {
          if (!n.textContent.trim()) continue;
          // Text a screen reader alone reads (a visually hidden span) or a closed tooltip is not drawn.
          const host = n.parentElement; const hb = host.getBoundingClientRect(); const hs = getComputedStyle(host);
          if (hb.width <= 1 || hb.height <= 1 || hs.visibility === "hidden" || hs.clipPath.includes("inset(50%") || /rect\(0/.test(hs.clip) || host.closest("template, [hidden], [popover]:not(:popover-open)")) continue;
          const r = document.createRange(); r.selectNodeContents(n);
          for (const rect of r.getClientRects()) { if (rect.width < 1) continue; right = Math.max(right, rect.right); leftmost = Math.min(leftmost, rect.left); }
        }
        if (right === -Infinity) continue;
        const [t0, t1] = edges[track];
        const over = Math.round(Math.max(right - t1, t0 - leftmost) * 10) / 10;
        const lines = Math.round(cell.getBoundingClientRect().height / parseFloat(getComputedStyle(cell).lineHeight || "20"));
        const text = cell.textContent.trim().replace(/\s+/g, " ").slice(0, 60);
        const w = worst[cls];
        if (!w || over > w.over) worst[cls] = { over, trackWidth: Math.round(t1 - t0), textWidth: Math.round(right - leftmost), lines, text };
      }
    }
    return { lang: document.documentElement.lang, h1: document.querySelector("h1")?.textContent, rows: rows.length, template, worst };
  });
  console.log(JSON.stringify(result, null, 1));
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
