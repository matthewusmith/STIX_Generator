// Records a tour of the STIX Workbench for docs/workbench-demo.gif.
//
// Run it through scripts/make_demo_gif.py, which sets up a throwaway Workbench server holding
// only the fictional Glass Heron run (data/notional_reports/01-glass-heron-maritime-espionage.txt)
// and converts the video to a GIF. The clicks below name items in that run's extraction
// (PIERGATE, the BRINE LANTERN -> tidewater-cdn relationship), so they're specific to it.
//
// It never saves a gold file and never asks Claude for a review, so it makes no API calls.
//
// Usage: node record_demo.js <server URL> <output folder>
// Writes <output folder>/demo.webm and prints TRIM=<seconds of page load to cut from the start>.
// Needs Playwright: set PW_PATH to its folder, or install it where Node can find it.
const { chromium } = require(process.env.PW_PATH || "playwright");
const fs = require("fs");
const path = require("path");

const BASE = process.argv[2];
const OUT_DIR = process.argv[3];
const W = 1440, H = 900;

// A visible cursor and click ripple: headless recordings don't draw the real pointer.
const CURSOR = `
  window.addEventListener("DOMContentLoaded", () => {
    const c = document.createElement("div");
    c.style.cssText = "position:fixed;left:0;top:0;width:18px;height:18px;margin:-2px 0 0 -2px;z-index:2147483647;pointer-events:none;transition:transform .08s";
    c.innerHTML = '<svg width="18" height="18" viewBox="0 0 18 18"><path d="M2 1 L2 15 L6 11.5 L8.6 17 L11 16 L8.4 10.6 L13.5 10.6 Z" fill="#fff" stroke="#000" stroke-width="1.2" stroke-linejoin="round"/></svg>';
    document.body.appendChild(c);
    let x = -50, y = -50;
    const place = () => { c.style.left = x + "px"; c.style.top = y + "px"; };
    place();
    document.addEventListener("mousemove", e => { x = e.clientX; y = e.clientY; place(); }, true);
    document.addEventListener("mousedown", () => {
      c.style.transform = "scale(.85)";
      const r = document.createElement("div");
      r.style.cssText = "position:fixed;left:" + (x - 14) + "px;top:" + (y - 14) + "px;width:28px;height:28px;border-radius:50%;border:2px solid #6fe3a4;z-index:2147483646;pointer-events:none;opacity:.9;transition:transform .45s ease-out,opacity .45s ease-out";
      document.body.appendChild(r);
      requestAnimationFrame(() => { r.style.transform = "scale(1.8)"; r.style.opacity = "0"; });
      setTimeout(() => r.remove(), 500);
    }, true);
    document.addEventListener("mouseup", () => { c.style.transform = ""; }, true);
  });`;

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: W, height: H }, recordVideo: { dir: OUT_DIR, size: { width: W, height: H } } });
  await context.addInitScript(CURSOR);
  const t0 = Date.now();
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(String(e)));

  await page.goto(BASE);
  await page.getByText("server connected").waitFor();
  await page.getByText("1 match highlighted").waitFor();
  await page.mouse.move(720, 450);
  await page.waitForTimeout(600);
  const trim = (Date.now() - t0) / 1000;

  const pause = ms => page.waitForTimeout(ms);
  async function moveTo(locator, dx = 0) {
    await locator.scrollIntoViewIfNeeded();
    const b = await locator.boundingBox();
    const x = b.x + Math.min(b.width / 2, 60) + dx, y = b.y + b.height / 2;
    await page.mouse.move(x, y, { steps: 22 });
    return { x, y };
  }
  async function click(locator, dx) {
    await moveTo(locator, dx);
    await pause(250);
    await page.mouse.down(); await page.mouse.up();
  }
  const text = (t, exact = true) => page.getByText(t, { exact }).first();

  // 1. The opening view: report on the left, extraction in the middle, inspector right.
  await pause(1800);

  // 2. Click the campaign: its evidence lights up in the report.
  await click(text("Operation GLASS HERON"));
  await pause(2200);

  // 3. A malware row, then hover the TYPE chips to preview what each type means.
  await click(text("PIERGATE"));
  await pause(1500);
  await moveTo(text("tool"));
  await pause(1600);
  await moveTo(text("malware"));
  await pause(900);

  // 4. The downgraded filter: relationships the verifier weakened.
  await click(text("downgraded"));
  await pause(1000);
  await click(page.getByText(/BRINE LANTERN\s+uses\s+→\s+tidewater-cdn\.test/).first());
  await pause(2600);

  // 5. Back to everything, then the relationship map.
  await click(text("all"));
  await pause(500);
  await click(text("MAP"));
  await pause(3200);

  // 6. Schema validation of the STIX bundle built from the current edits.
  await click(text("VALIDATION"));
  await pause(2600);

  // 7. The pre-save checks (closed again without saving or asking Claude).
  await click(text("save as golden ↓"));
  await pause(3600);
  await click(text("Cancel"));
  await pause(1200);

  await page.close();
  const video = await page.video().path();
  await context.close();
  await browser.close();
  const out = path.join(OUT_DIR, "demo.webm");
  fs.renameSync(video, out);
  console.log("VIDEO=" + out);
  console.log("TRIM=" + trim.toFixed(2));
  console.log("ERRORS=" + (errors.join(" | ") || "none"));
})().catch(e => { console.error(e); process.exit(1); });
