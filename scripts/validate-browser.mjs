import { chromium } from "playwright";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const visualDir = path.join(root, "artifacts", "nex-ping-visual-review");
fs.mkdirSync(visualDir, { recursive:true });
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
let customerSmokeMode = false;
let customerCart = [];
const customerPlans = [
  { id:"cart-plan-a", title:"Cart Smoke 30 Day", duration_days:30, quota_bytes:10737418240, price_minor:120000, protocol:"WIREGUARD", region_code:"GLOBAL", is_active:1 },
  { id:"cart-plan-b", title:"Cart Smoke 60 Day", duration_days:60, quota_bytes:21474836480, price_minor:210000, protocol:"WIREGUARD", region_code:"GERMANY", is_active:1 }
];
const cartTotal = () => customerCart.reduce((sum,item)=>sum+item.price_minor*item.quantity,0);
const cartPayload = () => ({ success:true, items:customerCart.map(item=>({...item})), total:cartTotal() });
let browser;

try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  browser = await chromium.launch({ headless:true });
  const context = await browser.newContext({ viewport:{ width:390, height:844 }, deviceScaleFactor:1 });
  const page = await context.newPage();
  page.on("pageerror", error => browserErrors.push({ page:"homepage", message:error.message }));
  await context.route("**/api/**", async route => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (p === "/api/plans") {
      homepagePlanReads++;
      return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, plans:customerSmokeMode?customerPlans:plans }) });
    }
    if (p === "/api/health") return route.fulfill({ status:healthAvailable?200:503, contentType:"application/json", body:JSON.stringify({ success:healthAvailable, database:healthAvailable?"connected":"unavailable" }) });
    if (p === "/api/site-settings") return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, settings:siteSettings }) });
    if (p === "/api/customer/me") return route.fulfill({ status:customerSmokeMode?200:401, contentType:"application/json", body:JSON.stringify(customerSmokeMode?{success:true,customer:{id:"browser-customer",display_name:"Cart Smoke Customer",email:"cart@example.test",status:"active"}}:{success:false}) });
    if (p === "/api/customer/cart") {
      if (route.request().method()==="GET") return route.fulfill({status:200,contentType:"application/json",body:JSON.stringify(cartPayload())});
      const body=route.request().postDataJSON()||{};
      if(route.request().method()==="POST"){
        const plan=customerPlans.find(item=>item.id===body.plan_id);
        if(!plan)return route.fulfill({status:404,contentType:"application/json",body:JSON.stringify({success:false,message:"plan not found"})});
        const existing=customerCart.find(item=>item.plan_id===plan.id);
        if(existing)existing.quantity=Math.min(20,existing.quantity+Number(body.quantity||1));
        else customerCart.push({...plan,plan_id:plan.id,quantity:Number(body.quantity||1)});
      } else if(route.request().method()==="PUT"){
        const existing=customerCart.find(item=>item.plan_id===body.plan_id);
        if(existing)existing.quantity=Number(body.quantity);
      } else if(route.request().method()==="DELETE"){
        customerCart=body.clear?[]:customerCart.filter(item=>item.plan_id!==body.plan_id);
      }
      return route.fulfill({status:200,contentType:"application/json",body:JSON.stringify(cartPayload())});
    }
    if (p === "/api/owner/me") return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, owner:{ id:"test-owner" } }) });
    if (p === "/api/staff/me") return route.fulfill({ status:401, contentType:"application/json", body:JSON.stringify({ success:false }) });
    return route.fulfill({ status:200, contentType:"application/json", body:JSON.stringify({ success:true, plans:[], customers:[], orders:[], tickets:[], staff:[], servers:[], settings:{}, data:[], results:[] }) });
  });

  await page.goto(`http://127.0.0.1:${address.port}/`, { waitUntil:"domcontentloaded" });
  await page.locator("#planGrid .plan").first().waitFor();
  await page.screenshot({ path:path.join(visualDir,"homepage-mobile-390.png"), fullPage:true });
  await page.setViewportSize({ width:1365, height:900 });
  await page.screenshot({ path:path.join(visualDir,"homepage-desktop-1365.png"), fullPage:true });
  await page.setViewportSize({ width:390, height:844 });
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
  const responsiveWidths = [320, 360, 390, 430, 600, 768, 900, 1024, 1365];
  for (const width of responsiveWidths) {
    await page.setViewportSize({ width, height:900 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    assert.equal(overflow, false, `homepage must not overflow horizontally at ${width}px`);
  }
  console.log("PASS: public homepage has no horizontal overflow from 320px mobile through 1365px desktop");

  for (const file of ["access.html", "customer.html", "staff.html", "owner.html"]) {
    const smoke = await context.newPage();
    smoke.on("pageerror", error => browserErrors.push({ page:file, message:error.message }));
    const response = await smoke.goto(`http://127.0.0.1:${address.port}/${file}`, { waitUntil:"domcontentloaded" });
    assert.ok(response && response.ok(), `${file} must load successfully`);
    const direction = await smoke.locator("html").getAttribute("dir");
    await smoke.screenshot({ path:path.join(visualDir, `${file.replace(".html","")}-mobile-390.png`), fullPage:true });
    await smoke.setViewportSize({ width:1365, height:900 });
    await smoke.screenshot({ path:path.join(visualDir, `${file.replace(".html","")}-desktop-1365.png`), fullPage:true });
    await smoke.setViewportSize({ width:390, height:844 });
    assert.equal(direction, "rtl", `${file} must declare RTL layout`);
    assert.equal(await smoke.locator('link[href^="/nex-ping-final-layout.css"]').count(), 1, `${file} must load the final shared responsive layout`);
    for (const width of responsiveWidths) {
      await smoke.setViewportSize({ width, height:900 });
      const overflow = await smoke.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      assert.equal(overflow, false, `${file} must not overflow horizontally at ${width}px`);
    }
    await smoke.close();
    console.log(`PASS: ${file} loads RTL without horizontal overflow from 320px to 1365px`);
  }

  customerSmokeMode = true;
  customerCart = [];
  const customer = await context.newPage();
  customer.on("pageerror", error => browserErrors.push({ page:"customer-cart-integration", message:error.message }));
  await customer.goto(`http://127.0.0.1:${address.port}/customer.html`, { waitUntil:"domcontentloaded" });
  await customer.locator("#customerArea:not([hidden])").waitFor({ timeout:5000 });
  await customer.locator("[data-view='buy']").first().click();
  await customer.locator("#view-buy.active").waitFor();
  await customer.locator("[data-view='account']").click();
  await customer.locator("#view-account.active").waitFor();
  await customer.locator("[data-view='orders']").click();
  await customer.locator("#view-orders.active").waitFor();
  await customer.locator("[data-view='buy']").click();
  await customer.locator("#view-buy.active").waitFor();
  console.log("PASS: customer portal navigation switches between Buy, Account and Orders views on mobile");
  await customer.locator("#plans [data-plan-id='cart-plan-a'] .order-btn").click();
  await customer.locator("#cartItems .cart-line").waitFor();
  await customer.locator("#plans [data-plan-id='cart-plan-b'] .order-btn").click();
  await customer.locator("#cartItems .cart-line").nth(1).waitFor({ state:"attached", timeout:5000 });
  assert.equal(await customer.locator("#cartItems .cart-line").count(),2,"customer can add multiple distinct plans to the cart");
  await customer.locator("#cartItems .cart-line").first().getByRole("button",{name:"زیاد کردن تعداد"}).click();
  await customer.locator("#cartItems .cart-line").first().locator(".cart-quantity").getByText("۲").waitFor();
  assert.match(await customer.locator("#cartTotal").innerText(),/450,000|۴۵۰٬۰۰۰|۴۵۰٬۰۰۰/,"cart total must update after quantity changes");
  const removedLine = customer.locator("#cartItems .cart-line").nth(1);
  await removedLine.getByRole("button",{name:"حذف"}).click();
  await removedLine.waitFor({ state:"detached", timeout:5000 });
  assert.equal(await customer.locator("#cartItems .cart-line").count(),1,"customer can remove an individual cart item");
  assert.match(await customer.locator("#cartItems").innerText(),/Cart Smoke 30 Day/,"remaining cart item stays visible after removal");
  customer.on("dialog", dialog => dialog.accept());
  await customer.locator("#clearCartButton").click();
  await customer.locator("#cartItems .empty").waitFor();
  assert.equal(await customer.locator("#checkoutCartButton").isDisabled(),true,"checkout is disabled when the cart is empty");
  assert.equal(await customer.locator("#headerCartCount").innerText(),"۰","cart badge resets after clearing");
  console.log("PASS: customer cart supports multiple plans, quantity changes, individual removal, and clear-cart empty state");
  await customer.close();
  customerSmokeMode = false;

  const guest = await context.newPage();
  guest.on("pageerror", error => browserErrors.push({ page:"customer-guest-auth", message:error.message }));
  await guest.goto(`http://127.0.0.1:${address.port}/customer.html?mode=register`, { waitUntil:"domcontentloaded" });
  await guest.locator("#authSection:not([hidden])").waitFor({ timeout:5000 });
  assert.equal(await guest.locator("#customerArea").isVisible(), false, "guest must never see the authenticated customer area");
  assert.equal(await guest.locator("#welcomeCredit").isVisible(), false, "guest must never see the welcome reward");
  assert.match(await guest.locator("#authTitle").innerText(), /ساخت حساب مشتری/, "register link must open the actual registration form");
  assert.equal(await guest.locator("#registerForm").isVisible(), true, "registration form must be visible to a guest");
  await guest.locator('[data-auth-tab="login"]').click();
  assert.equal(await guest.locator("#loginForm").isVisible(), true, "guest can switch to login");
  assert.equal(await guest.locator("#registerForm").isVisible(), false, "login switch hides registration form");
  await guest.close();
  console.log("PASS: unauthenticated customer sees only login/register; no welcome reward or customer dashboard is exposed");

  const ownerPortal = await context.newPage();
  ownerPortal.on("pageerror", error => browserErrors.push({ page:"owner-portal-navigation", message:error.message }));
  await ownerPortal.goto(`http://127.0.0.1:${address.port}/owner.html`, { waitUntil:"domcontentloaded" });
  await ownerPortal.locator("#dashboard:not(.hidden)").waitFor({ timeout:5000 });
  await ownerPortal.screenshot({ path:path.join(visualDir,"owner-command-center-mobile-390.png"), fullPage:true });
  await ownerPortal.setViewportSize({ width:1365, height:900 });
  await ownerPortal.screenshot({ path:path.join(visualDir,"owner-command-center-desktop-1365.png"), fullPage:true });
  await ownerPortal.setViewportSize({ width:390, height:844 });
  for (const tab of ["overview","preview","plans","discounts","customers","orders","tickets","staff","reports","site","security"]) {
    const button = ownerPortal.locator(`[data-tab="${tab}"]`);
    await button.click();
    await ownerPortal.locator(`#tab-${tab}.active`).waitFor({ timeout:5000 });
    assert.equal(await button.getAttribute("class").then(v => (v||"").includes("active")), true, `owner tab ${tab} must show active state`);
  }
  console.log("PASS: owner command center navigates across all 11 management sections");
  await ownerPortal.close();

  assert.deepEqual(browserErrors, [], "browser pages must not emit uncaught JavaScript errors; inspect page/message entries above");
  console.log("PASS: no uncaught browser JavaScript errors on smoke-tested pages");
} finally {
  if (browser) await browser.close();
  await new Promise(resolve => server.close(resolve));
}
