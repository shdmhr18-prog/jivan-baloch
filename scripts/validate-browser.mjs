import { chromium } from "playwright";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const mime = { ".html":"text/html; charset=utf-8", ".css":"text/css; charset=utf-8", ".js":"text/javascript; charset=utf-8", ".svg":"image/svg+xml" };
const server = http.createServer((req, res) => {
  const pathname = decodeURIComponent(new URL(req.url, "http://127.0.0.1").pathname);
  const relative = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const target = path.resolve(root, relative);
  if (!target.startsWith(root + path.sep) || !fs.existsSync(target) || !fs.statSync(target).isFile()) {
    res.writeHead(404); res.end("Not found"); return;
  }
  res.writeHead(200, { "Content-Type": mime[path.extname(target)] || "application/octet-stream", "Cache-Control":"no-store" });
  fs.createReadStream(target).pipe(res);
});

let plans = [
  { id:"available-plan", title:"Browser Smoke Available", description:"", duration_days:30, quota_bytes:10737418240, device_limit:1, protocol:"WIREGUARD", region_code:"GLOBAL", server_id:"server-1", is_available:1, price_minor:120000, original_price_minor:120000, currency:"TOMAN", sort_order:1, is_active:1 },
  { id:"offline-plan", title:"Browser Smoke Offline", description:"", duration_days:30, quota_bytes:5368709120, device_limit:1, protocol:"WIREGUARD", region_code:"GLOBAL", server_id:null, is_available:0, price_minor:80000, original_price_minor:80000, currency:"TOMAN", sort_order:2, is_active:1 }
];
let homepagePlanReads = 0;
const browserErrors = [];
let siteSettings = {};
let healthAvailable = true;
let browser;

try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  browser = await chromium.launch({ headless:true });
  const context = await browser.newContext({ viewport:{ width:390, height:844 }, deviceScaleFactor:1 });
  const page = await context.newPage();
  page.on("pageerror", error => browserErrors.push({ page:"homepage", message:error.message }));
  await page.route("**/api/**", async route => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (p === "/api/plans") {
      homepagePlanReads++;
      return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, plans }) });
    }
    if (p === "/api/health") return route.fulfill({ status:healthAvailable?200:503, contentType:"application/json", body:JSON.stringify({ success:healthAvailable, database:healthAvailable?"connected":"unavailable" }) });
    if (p === "/api/site-settings") return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, settings:siteSettings }) });
    if (p === "/api/customer/me") return route.fulfill({ status:401, contentType:"application/json", body:JSON.stringify({ success:false }) });
    if (p === "/api/owner/me") return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, owner:{ id:"test-owner" } }) });
    if (p === "/api/staff/me") return route.fulfill({ status:401, contentType:"application/json", body:JSON.stringify({ success:false }) });
    return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, plans:[], customers:[], orders:[], tickets:[], staff:[], servers:[], settings:{}, data:[], results:[] }) });
  });

  await page.goto(`http://127.0.0.1:${address.port}/`, { waitUntil:"domcontentloaded" });
  await page.locator("#planGrid .plan").first().waitFor();
  await page.locator("#systemOverall").getByText("هسته سایت در دسترس است").waitFor({ timeout:5000 });
  healthAvailable = false;
  await page.evaluate(() => loadSystemStatus());
  assert.match(await page.locator("#systemOverall").innerText(), /نیازمند بررسی/, "health panel must show an error state when API health fails");
  healthAvailable = true;
  await page.evaluate(() => loadSystemStatus());
  assert.match(await page.locator("#systemOverall").innerText(), /هسته سایت در دسترس است/, "health panel must recover after API health returns");
  console.log("PASS: public health panel reflects healthy and failed API responses without false-green status");
  assert.equal(await page.locator("#planGrid .plan").count(), 2, "public plan catalog renders both plans");
  assert.equal(await page.locator("#planGrid .plan").nth(0).locator("a").count(), 1, "available plan has a purchase link");
  assert.equal(await page.locator("#planGrid .plan").nth(1).locator("a").count(), 0, "unavailable plan has no purchase link");
  assert.match(await page.locator("#planGrid .plan").nth(1).innerText(), /به‌زودی/);
  console.log("PASS: public catalog renders and blocks purchase for unavailable plans");

  const owner = await context.newPage();
  owner.on("pageerror", error => browserErrors.push({ page:"owner-integration", message:error.message }));
  await owner.goto(`http://127.0.0.1:${address.port}/owner.html`, { waitUntil:"domcontentloaded" });
  await owner.evaluate(() => {
    if (typeof notifyPublicSiteChange !== "function") throw new Error("Owner catalog notifier is unavailable");
  });
  const readsBefore = homepagePlanReads;
  plans = [{ ...plans[0], title:"Owner Updated Catalog Smoke" }, plans[1]];
  await owner.evaluate(() => notifyPublicSiteChange("catalog"));
  await page.getByRole("heading", { name:"Owner Updated Catalog Smoke" }).waitFor({ timeout:5000 });
  assert.ok(homepagePlanReads > readsBefore, "Owner catalog notification reloads public plan data");
  console.log("PASS: Owner catalog update notification refreshes the public homepage");

  siteSettings = { hero_title:"Owner Updated Hero Smoke" };
  await owner.evaluate(() => notifyPublicSiteChange("settings"));
  await page.locator("#heroTitle").getByText("Owner Updated Hero Smoke").waitFor({ timeout:5000 });
  console.log("PASS: Owner site-settings notification refreshes public homepage content");

  const menuButton = page.locator("#menuBtn");
  await menuButton.click();
  assert.equal(await menuButton.getAttribute("aria-expanded"), "true", "mobile navigation opens with an accurate expanded state");
  await menuButton.click();
  assert.equal(await menuButton.getAttribute("aria-expanded"), "false", "mobile navigation closes with an accurate expanded state");
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  assert.equal(mobileOverflow, false, "homepage must not overflow horizontally at a 390px mobile viewport");
  await page.setViewportSize({ width:1365, height:900 });
  const desktopHomepageOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  assert.equal(desktopHomepageOverflow, false, "homepage must not overflow horizontally at a desktop viewport");
  console.log("PASS: public homepage navigation and layout work at mobile and desktop widths");

  for (const file of ["access.html", "customer.html", "staff.html", "owner.html"]) {
    const smoke = await context.newPage();
    smoke.on("pageerror", error => browserErrors.push({ page:file, message:error.message }));
    const response = await smoke.goto(`http://127.0.0.1:${address.port}/${file}`, { waitUntil:"domcontentloaded" });
    assert.ok(response && response.ok(), `${file} must load successfully`);
    const direction = await smoke.locator("html").getAttribute("dir");
    assert.equal(direction, "rtl", `${file} must declare RTL layout`);
    const mobileOverflow = await smoke.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    assert.equal(mobileOverflow, false, `${file} must not overflow horizontally at a 390px mobile viewport`);
    await smoke.setViewportSize({ width:1365, height:900 });
    const desktopOverflow = await smoke.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    assert.equal(desktopOverflow, false, `${file} must not overflow horizontally at a desktop viewport`);
    await smoke.close();
    console.log(`PASS: ${file} loads RTL without horizontal overflow on mobile or desktop`);
  }

  assert.deepEqual(browserErrors, [], "browser pages must not emit uncaught JavaScript errors; inspect page/message entries above");
  console.log("PASS: no uncaught browser JavaScript errors on smoke-tested pages");
} finally {
  if (browser) await browser.close();
  await new Promise(resolve => server.close(resolve));
}
