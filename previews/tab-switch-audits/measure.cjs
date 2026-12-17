// Measures what a click on a page tab costs, on one or more preview servers.
// Usage: node measure.cjs <out-dir> <label>=<base-url> [<label>=<base-url> ...]
//   env: WEB_PACKAGE_JSON (apps/web/package.json, for @playwright/test), EX (Chromium executable, optional),
//        ONLY (comma-separated pair keys), VIDEO (comma-separated pair keys, default frameworks,trust-center),
//        NO_VIDEO=1, NO_MEASURE=1, CHECK_AUDITS=1 (also walk the Audit engagements list tabs)
// Writes <out-dir>/results.json, <out-dir>/<label>-<page>.webm and, with ffmpeg on PATH, a GIF of each.
const { createRequire } = require("module");
const path = require("path");
const fs = require("fs");
const { execFileSync } = require("child_process");
const req = createRequire(process.env.WEB_PACKAGE_JSON || path.resolve(__dirname, "../../apps/web/package.json"));
const { chromium } = req("@playwright/test");

const [OUT, ...TARGETS] = process.argv.slice(2);
fs.mkdirSync(OUT, { recursive: true });
const ONLY = process.env.ONLY ? process.env.ONLY.split(",") : null;
const RUNS = 5;

// key, first address, the tab row's accessible name, the two tabs, then (optional) the accessible name of each
// tab's table, for the "rows visible" time.
const PAIRS = [
  ["frameworks", "/frameworks", "Frameworks sections", "All frameworks", "Applicability statements"],
  ["trust-center", "/trust-center", "Trust Center sections", "Overview", "Documents"],
  ["evidence", "/evidence?section=documents", "Evidence sections", "Documents", "Requests", "Documents", "Evidence requests"],
  ["audits", "/audits/engagements", "Audits sections", "Audit engagements", "Internal audits", "Engagements", "Internal audits"],
  ["risks", "/risk-register", "Risk lists", "Open", "Closed"],
  ["policies", "/policies", "Policy views", "All", "Required"],
  ["people", "/people", "People views", "People", "Devices"],
];
const VIDEO_PAIRS = process.env.VIDEO ? process.env.VIDEO.split(",") : ["frameworks", "trust-center"];

// Runs in the page. arm() is called just before the click; result() resolves when the switch has settled.
function inPage() {
  const SETTLE_HOLD_MS = 400;
  const TIMEOUT_MS = 10000;
  const visible = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  const outsideRail = (el) => !el.closest("nav.oc-sb");
  const tabRow = (label) => [...document.querySelectorAll("nav.oc-area-nav")].find((n) => n.getAttribute("aria-label") === label);
  const tabLink = (label, name) => {
    const row = tabRow(label);
    if (!row) return null;
    // A tab may end with a count ("Open 5").
    return [...row.querySelectorAll("a")].find((a) => {
      const text = a.textContent.trim();
      return text === name || (text.startsWith(name + " ") && /^\d+$/.test(text.slice(name.length + 1).trim()));
    }) || null;
  };
  const scroller = () => {
    const shell = document.querySelector('.astryx-layout-content[role="main"]');
    const candidates = [...document.querySelectorAll("*")].filter((el) => {
      if (!outsideRail(el) || el.scrollHeight <= el.clientHeight + 40) return false;
      const overflow = getComputedStyle(el).overflowY;
      return overflow === "auto" || overflow === "scroll";
    });
    const h1 = document.querySelector("h1");
    // The scroll container the page's content sits in: the innermost one that holds the h1, else the shell.
    const holding = candidates.filter((el) => h1 && el.contains(h1));
    return holding[holding.length - 1] || candidates.find((el) => shell && shell.contains(el)) || null;
  };
  const busyState = () => {
    const skeletons = [...document.querySelectorAll('[class*="skeleton"]')].filter((el) => outsideRail(el) && visible(el));
    const busy = [...document.querySelectorAll('[aria-busy="true"]')].filter((el) => outsideRail(el) && visible(el));
    const loading = [...document.querySelectorAll('[role="status"], [role="progressbar"]')]
      .filter((el) => outsideRail(el) && visible(el) && (el.getAttribute("role") === "progressbar" || /loading/i.test(el.textContent || "")));
    return { skeletons, busy, loading };
  };
  // The tab's list has painted: its table shows a real row (no skeleton in it), or an empty state shows.
  const rowsVisible = (table) => {
    if (!table) return null;
    const t = [...document.querySelectorAll("table")].find((el) => el.getAttribute("aria-label") === table && visible(el));
    const row = t && [...t.querySelectorAll("tbody tr")].find((tr) => visible(tr) && !tr.querySelector('[class*="skeleton"]') && tr.textContent.trim() !== "");
    if (row) return true;
    return [...document.querySelectorAll('[class*="empty-state"]')].some((el) => outsideRail(el) && visible(el));
  };
  const describe = (el) => (el ? `${el.tagName.toLowerCase()} "${(el.textContent || "").trim().slice(0, 40)}"` : "none");
  const rect = (el) => {
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return { left: Math.round(r.left * 10) / 10, width: Math.round(r.width * 10) / 10 };
  };

  window.__tab = {
    exists: (label, name) => !!tabLink(label, name),
    arm(label, name, scrollBy, table) {
      const h1 = document.querySelector("h1");
      const row = tabRow(label);
      const sc = scroller();
      if (sc && scrollBy) sc.scrollTop = Math.min(scrollBy, sc.scrollHeight - sc.clientHeight);
      const mark = Symbol("before");
      if (h1) h1.__mark = mark;
      if (row) row.__mark = mark;
      if (sc) sc.__mark = mark;
      const before = { scrollTop: sc ? sc.scrollTop : null, scrollable: !!sc, h1: rect(h1) };
      let t0 = null;
      document.addEventListener("click", () => { t0 = performance.now(); }, { capture: true, once: true });
      window.__tabResult = new Promise((resolve) => {
        const armedAt = performance.now();
        const frames = { total: 0, noH1: 0, skeleton: 0, busyOnly: 0, tabRowMissing: 0 };
        const skeletonClasses = new Set();
        let currentAt = null;
        let settledAt = null;
        let rowsAt = null;
        let rowsFrame = null;
        let frameNo = 0;
        const busyElements = new Set();
        const finish = (timedOut) => {
          const h1After = document.querySelector("h1");
          const rowAfter = tabRow(label);
          const scAfter = scroller();
          resolve({
            timedOut,
            settleMs: settledAt === null ? null : Math.round((settledAt - t0) * 10) / 10,
            ariaCurrentMs: currentAt === null ? null : Math.round((currentAt - t0) * 10) / 10,
            rowsVisibleMs: rowsAt === null ? null : Math.round((rowsAt - t0) * 10) / 10,
            rowsVisibleAtFrame: rowsFrame,
            busyElements: [...busyElements].slice(0, 6),
            frames,
            skeletonClasses: [...skeletonClasses].slice(0, 8),
            sameH1: !!h1After && h1After.__mark === mark,
            sameTabRow: !!rowAfter && rowAfter.__mark === mark,
            sameScroller: !!scAfter && scAfter.__mark === mark,
            scrollTopBefore: before.scrollTop,
            scrollTopAfter: scAfter ? scAfter.scrollTop : null,
            h1Before: before.h1,
            h1After: rect(h1After),
            focus: describe(document.activeElement),
            focusOnClickedTab: document.activeElement === tabLink(label, name),
          });
        };
        const tick = (now) => {
          if (t0 === null) {
            if (now - armedAt > TIMEOUT_MS) return finish(true);
            return requestAnimationFrame(tick);
          }
          const link = tabLink(label, name);
          const isCurrent = !!link && link.getAttribute("aria-current") === "page";
          const { skeletons, busy, loading } = busyState();
          const hasH1 = !!document.querySelector("h1");
          const isBusy = skeletons.length > 0 || busy.length > 0 || loading.length > 0;
          frameNo += 1;
          if (rowsAt === null && isCurrent && rowsVisible(table)) { rowsAt = now; rowsFrame = frameNo; }
          busy.forEach((el) => busyElements.add(`${el.tagName.toLowerCase()}${el.getAttribute("aria-label") ? `[${el.getAttribute("aria-label")}]` : ""}.${String(el.className).split(" ").filter((c) => c.startsWith("oc-")).join(".")}`));
          loading.forEach((el) => busyElements.add(`status "${(el.textContent || "").trim().slice(0, 30)}"`));
          if (settledAt === null || isBusy || !isCurrent) {
            frames.total += 1;
            if (!hasH1) frames.noH1 += 1;
            if (skeletons.length > 0) frames.skeleton += 1;
            else if (isBusy) frames.busyOnly += 1;
            if (!tabRow(label)) frames.tabRowMissing += 1;
            skeletons.forEach((el) => skeletonClasses.add(String(el.className).split(" ").find((c) => c.includes("skeleton"))));
          }
          if (isCurrent && currentAt === null) currentAt = now;
          if (isCurrent && !isBusy && hasH1) {
            if (settledAt === null) settledAt = now;
            if (now - settledAt >= SETTLE_HOLD_MS) return finish(false);
          } else {
            settledAt = null;
          }
          if (now - t0 > TIMEOUT_MS) return finish(true);
          requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
      });
      return before;
    },
  };
}

const median = (values) => {
  const sorted = values.filter((v) => v !== null && v !== undefined).sort((a, b) => a - b);
  if (!sorted.length) return null;
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : Math.round(((sorted[mid - 1] + sorted[mid]) / 2) * 10) / 10;
};

async function signIn(ctx, url) {
  await ctx.addInitScript(() => localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" })));
  await ctx.addInitScript(inPage);
  const page = await ctx.newPage();
  await page.goto(url + "/");
  await page.getByText("Operator").first().click();
  await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
  return page;
}

const idle = async (page, extra = 300) => {
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(extra);
};

const linkOf = (page, label, name) =>
  page.getByRole("navigation", { name: label, exact: true }).getByRole("link", { name: new RegExp(`^${name}( \\d+)?$`) });

async function oneSwitch(page, label, name, table) {
  const requests = [];
  const onRequest = (request) => {
    const u = new URL(request.url());
    if (u.pathname.startsWith("/api/")) requests.push(`${request.method()} ${u.pathname}`);
  };
  await page.evaluate(([l, n, t]) => window.__tab.arm(l, n, 200, t), [label, name, table || null]);
  page.on("request", onRequest);
  let result;
  try {
    await linkOf(page, label, name).click();
    result = await page.evaluate(() => window.__tabResult);
  } catch (error) {
    // The document was replaced: the click loaded the page again instead of moving inside it.
    result = { fullDocumentLoad: true, error: String(error).slice(0, 160) };
  }
  page.off("request", onRequest);
  const session = requests.filter((r) => r === "GET /api/session").length;
  return { ...result, sessionRequests: session, otherApiRequests: requests.length - session, api: requests };
}

async function measurePair(page, url, [key, first, label, a, b, tableA, tableB]) {
  await page.goto(url + first);
  await idle(page, 500);
  const missing = [];
  for (const name of [a, b]) if (!(await page.evaluate(([l, n]) => window.__tab.exists(l, n), [label, name]))) missing.push(name);
  if (missing.length) return { key, skipped: `no tab ${missing.join(", ")} in "${label}" on ${first}` };
  // Visit the other tab once and come back, so both tabs' data is cached and the session scope is verified.
  await linkOf(page, label, b).click(); await idle(page, 500);
  await linkOf(page, label, a).click(); await idle(page, 500);
  const runs = { ab: [], ba: [] };
  for (let i = 0; i < RUNS; i += 1) {
    runs.ab.push(await oneSwitch(page, label, b, tableB)); await idle(page);
    runs.ba.push(await oneSwitch(page, label, a, tableA)); await idle(page);
  }
  const summary = {};
  for (const [dir, list] of Object.entries(runs)) {
    const all = (pick) => list.every(pick);
    summary[dir] = {
      settleMsMedian: median(list.map((r) => r.settleMs)),
      settleMsAll: list.map((r) => r.settleMs),
      ariaCurrentMsMedian: median(list.map((r) => r.ariaCurrentMs)),
      rowsVisibleMsMedian: median(list.map((r) => r.rowsVisibleMs)),
      rowsVisibleMsAll: list.map((r) => r.rowsVisibleMs),
      rowsVisibleAtFrame: list.map((r) => r.rowsVisibleAtFrame),
      busyOnlyFramesMedian: median(list.map((r) => r.frames?.busyOnly)),
      busyElements: [...new Set(list.flatMap((r) => r.busyElements || []))],
      skeletonFramesMedian: median(list.map((r) => r.frames?.skeleton)),
      noH1FramesMedian: median(list.map((r) => r.frames?.noH1)),
      tabRowMissingFramesMedian: median(list.map((r) => r.frames?.tabRowMissing)),
      framesToSettleMedian: median(list.map((r) => r.frames?.total)),
      switchesWithSkeleton: list.filter((r) => (r.frames?.skeleton || 0) > 0).length,
      switchesWithNoH1: list.filter((r) => (r.frames?.noH1 || 0) > 0).length,
      skeletonClasses: [...new Set(list.flatMap((r) => r.skeletonClasses || []))],
      sameH1: all((r) => r.sameH1), sameTabRow: all((r) => r.sameTabRow), sameScroller: all((r) => r.sameScroller),
      sessionRequestsMedian: median(list.map((r) => r.sessionRequests)),
      otherApiRequestsMedian: median(list.map((r) => r.otherApiRequests)),
      otherApi: [...new Set(list.flatMap((r) => r.api.filter((x) => x !== "GET /api/session")))],
      scroll: list.map((r) => `${r.scrollTopBefore}->${r.scrollTopAfter}`),
      h1Left: [...new Set(list.map((r) => `${r.h1Before?.left}->${r.h1After?.left}`))],
      h1Width: [...new Set(list.map((r) => `${r.h1Before?.width}->${r.h1After?.width}`))],
      focus: [...new Set(list.map((r) => r.focus))],
      focusOnClickedTab: all((r) => r.focusOnClickedTab),
      timedOut: list.filter((r) => r.timedOut).length,
      fullDocumentLoads: list.filter((r) => r.fullDocumentLoad).length,
    };
  }
  return { key, first, tabRow: label, a, b, summary, runs };
}

async function record(browser, url, tag, pair) {
  const [key, first, label, a, b] = pair;
  const dir = path.join(OUT, `.video-${tag}-${key}`);
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, recordVideo: { dir, size: { width: 1440, height: 900 } } });
  const started = Date.now();
  const page = await signIn(ctx, url);
  await page.goto(url + first); await idle(page, 500);
  await linkOf(page, label, b).click(); await idle(page, 500);
  await linkOf(page, label, a).click(); await idle(page, 700);
  const from = (Date.now() - started) / 1000;
  for (let i = 0; i < 3; i += 1) {
    await linkOf(page, label, b).click(); await page.waitForTimeout(700);
    await linkOf(page, label, a).click(); await page.waitForTimeout(700);
  }
  const video = page.video();
  await ctx.close();
  const webm = path.join(OUT, `${tag}-${key}.webm`);
  fs.renameSync(await video.path(), webm);
  fs.rmSync(dir, { recursive: true, force: true });
  const out = { webm, switchesStartAtSeconds: Math.round(from * 10) / 10 };
  try {
    const gif = path.join(OUT, `${tag}-${key}.gif`);
    // Only the six switches, 15 frames a second, 1080 px wide.
    execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-ss", String(Math.max(0, from - 0.3)), "-i", webm,
      "-vf", "fps=15,scale=1080:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=96[p];[s1][p]paletteuse=dither=bayer:bayer_scale=4", gif]);
    out.gif = gif;
    out.gifBytes = fs.statSync(gif).size;
  } catch (error) {
    out.gifError = String(error).slice(0, 200);
  }
  return out;
}

// Audit engagements: its list tabs keep the right rows, and coming back from Internal audits shows them at once.
async function checkAuditsLists(page, url) {
  const listState = () => page.evaluate(() => {
    const vis = (el) => el.getClientRects().length > 0;
    const table = [...document.querySelectorAll("table")].find((t) => t.getAttribute("aria-label") === "Engagements" && vis(t));
    const next = [...document.querySelectorAll("button, a")].filter((el) => vis(el) && !el.closest("nav") && /^(next|previous|older|newer|load more)/i.test((el.textContent || "").trim() || el.getAttribute("aria-label") || ""));
    return {
      address: location.pathname + location.search,
      current: [...document.querySelectorAll('nav.oc-area-nav [aria-current="page"]')].map((a) => a.textContent.trim()),
      rows: table ? [...table.querySelectorAll("tbody tr")].map((tr) => (tr.querySelector("a, th, td")?.textContent || "").trim().slice(0, 70)) : [],
      emptyState: [...document.querySelectorAll('[class*="empty-state-title"]')].filter(vis).map((el) => el.textContent.trim()),
      skeletons: [...document.querySelectorAll('[class*="skeleton"]')].filter((el) => vis(el) && !el.closest("nav.oc-sb")).length,
      pagingControls: next.map((el) => `${(el.textContent || "").trim() || el.getAttribute("aria-label")}${el.disabled || el.getAttribute("aria-disabled") === "true" ? " (disabled)" : ""}`),
    };
  });
  const steps = [];
  await page.goto(url + "/audits/engagements"); await idle(page, 500);
  steps.push({ step: "Open (first load)", ...(await listState()) });
  for (const name of ["Closed", "Open", "Programme", "Open"]) {
    await linkOf(page, "Engagement lists", name).click(); await idle(page, 500);
    steps.push({ step: `list tab ${name}`, ...(await listState()) });
  }
  const away = await oneSwitch(page, "Audits sections", "Internal audits", "Internal audits"); await idle(page);
  const back = await oneSwitch(page, "Audits sections", "Audit engagements", "Engagements"); await idle(page, 500);
  steps.push({ step: "back from Internal audits", ...(await listState()) });
  const pick = (r) => ({ settleMs: r.settleMs, rowsVisibleMs: r.rowsVisibleMs, rowsVisibleAtFrame: r.rowsVisibleAtFrame, skeletonFrames: r.frames?.skeleton, busyOnlyFrames: r.frames?.busyOnly, api: r.api });
  return { steps, toInternalAudits: pick(away), backToEngagements: pick(back) };
}

(async () => {
  const browser = await chromium.launch(process.env.EX ? { executablePath: process.env.EX } : {});
  const resultsPath = path.join(OUT, "results.json");
  const results = fs.existsSync(resultsPath) ? JSON.parse(fs.readFileSync(resultsPath, "utf8")) : {};
  for (const target of TARGETS) {
    const [tag, url] = [target.slice(0, target.indexOf("=")), target.slice(target.indexOf("=") + 1)];
    results[tag] = results[tag] || { url, pairs: {}, videos: {} };
    if (!process.env.NO_MEASURE) {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
      const page = await signIn(ctx, url);
      for (const pair of PAIRS) {
        if (ONLY && !ONLY.includes(pair[0])) continue;
        const measured = await measurePair(page, url, pair).catch((error) => ({ key: pair[0], failed: String(error).slice(0, 300) }));
        results[tag].pairs[pair[0]] = measured;
        const s = measured.summary;
        console.log(tag, pair[0], measured.skipped || measured.failed || `A->B ${s.ab.settleMsMedian} ms (rows ${s.ab.rowsVisibleMsMedian}), B->A ${s.ba.settleMsMedian} ms (rows ${s.ba.rowsVisibleMsMedian}), skeleton in ${s.ab.switchesWithSkeleton + s.ba.switchesWithSkeleton}/10, same h1 ${s.ab.sameH1 && s.ba.sameH1}`);
      }
      if (process.env.CHECK_AUDITS) {
        results[tag].auditsListCheck = await checkAuditsLists(page, url).catch((error) => ({ failed: String(error).slice(0, 300) }));
        console.log(tag, "audits list check", JSON.stringify(results[tag].auditsListCheck));
      }
      await ctx.close();
    }
    if (!process.env.NO_VIDEO) {
      for (const pair of PAIRS.filter((p) => VIDEO_PAIRS.includes(p[0]) && (!ONLY || ONLY.includes(p[0])))) {
        results[tag].videos[pair[0]] = await record(browser, url, tag, pair).catch((error) => ({ failed: String(error).slice(0, 300) }));
        console.log(tag, "video", pair[0], JSON.stringify(results[tag].videos[pair[0]]));
      }
    }
    fs.writeFileSync(resultsPath, JSON.stringify(results, null, 1));
  }
  await browser.close();
})();
