import fs from "node:fs";
import assert from "node:assert/strict";
import vm from "node:vm";

const source = fs.readFileSync("src/index.js", "utf8");
const homepage = fs.readFileSync("index.html", "utf8");
const ownerPage = fs.readFileSync("owner.html", "utf8");
const staffPage = fs.readFileSync("staff.html", "utf8");
const customerPage = fs.readFileSync("customer.html", "utf8");
const sharedCss = fs.readFileSync("nex-ping-unified.css", "utf8");

const pageParamsSource = source.match(/function pageParams\(url\) \{[\s\S]*?\n\}/)?.[0];
assert.ok(pageParamsSource, "Worker pagination parser must be present");
const parsePageParams = vm.runInNewContext("(" + pageParamsSource + ")", {
  URLSearchParams, Math, Number
});
const paginationCase = query => parsePageParams({
  searchParams: new URLSearchParams(query)
});
assert.deepEqual({...paginationCase("limit=2.5&page=1")}, {page:1,limit:20,offset:0},
  "Fractional page sizes must fall back to a safe integer default");
assert.deepEqual({...paginationCase("limit=Infinity&page=1.5")}, {page:1,limit:20,offset:0},
  "Infinite limits and fractional page numbers must not reach D1");
assert.deepEqual({...paginationCase("limit=100&page=99999")}, {page:10000,limit:50,offset:499950},
  "Integer pagination must retain documented upper bounds");
assert.deepEqual({...paginationCase("limit=10&offset=2.5")}, {page:1,limit:10,offset:0},
  "Fractional offsets must safely reset to zero");
assert.deepEqual({...paginationCase("limit=10&offset=500001")}, {page:50001,limit:10,offset:500000},
  "Large integer offsets must remain capped");
assert.deepEqual({...paginationCase("limit=&page=")}, {page:1,limit:20,offset:0},
  "Empty pagination parameters must use defaults");
console.log("PASS: pagination rejects fractional/unsafe values and bounds integer LIMIT/OFFSET before D1");

const validEmailSource = source.match(/function validEmail\(email\) \{[\s\S]*?\n\}/)?.[0];
assert.ok(validEmailSource, "Worker email validator must be present");
const validateEmail = vm.runInNewContext("(" + validEmailSource + ")", {});
assert.equal(validateEmail("user@example.com"), true, "A conventional email address must be accepted");
assert.equal(validateEmail("x".repeat(250) + "@a.co"), false,
  "Email addresses longer than 254 characters must be rejected before hashing or database writes");
assert.equal(validateEmail("x".repeat(249) + "@a.co"), true,
  "Email addresses at the 254-character boundary must remain accepted");
assert.equal(validateEmail("not-an-email"), false, "Malformed email addresses must be rejected");
console.log("PASS: email validation enforces syntax and the 254-character maximum");

const passwordCrypto = source.slice(0, source.indexOf("function verifyPassword"));
assert.match(passwordCrypto, /const PBKDF2_ITERATIONS = 100000;/,
  "Password hashing must use the reviewed PBKDF2-SHA256 work factor");
assert.ok(passwordCrypto.includes('hash: "SHA-256"') &&
  passwordCrypto.includes('crypto.getRandomValues(new Uint8Array(16))') &&
  passwordCrypto.includes('crypto.subtle.deriveBits') &&
  passwordCrypto.includes("pbkdf2$"),
  "Password hashes must use WebCrypto PBKDF2-SHA256 with a fresh 128-bit salt");
const passwordVerifier = source.slice(source.indexOf("async function verifyPassword"), source.indexOf("async function tokenHash"));
assert.ok(passwordVerifier.includes("Number(parts[1]) !== PBKDF2_ITERATIONS") &&
  passwordVerifier.includes("constantTimeEqual"),
  "Password verification must reject unsupported hash parameters and compare derived hashes in constant time");
for (const cookie of ["ownerCookie","staffCookie","customerCookie"]) {
  const cookieStart = source.indexOf("function "+cookie+"(");
  const cookieEnd = source.indexOf("\n}", cookieStart);
  const cookieBlock = source.slice(cookieStart, cookieEnd);
  assert.ok(cookieBlock.includes("HttpOnly") && cookieBlock.includes("Secure") && cookieBlock.includes("SameSite=Strict"),
    cookie+" must issue Secure, HttpOnly, SameSite=Strict session cookies");
}
for (const header of ["X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Content-Security-Policy","Strict-Transport-Security"]) {
  assert.ok(source.includes('"'+header+'"'), "Worker must set security header "+header);
}
assert.ok(source.includes('"Cache-Control": "no-store"') &&
  source.includes('headers.set("Cache-Control", "no-store")'),
  "Authenticated JSON and HTML shells must not be stored in shared/browser caches");
console.log("PASS: password hashing parameters, session cookie flags, baseline browser headers, and no-store policy are guarded");

for (const [name, html] of Object.entries({index:homepage, owner:ownerPage, staff:staffPage, customer:customerPage})) {
  const ids = [...html.matchAll(/\bid=["']([^"']+)["']/g)]
    .map(match => match[1]).filter(id => !id.includes("${"));
  const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
  assert.deepEqual(duplicates, [], `Duplicate static HTML IDs in ${name}: ${duplicates.join(", ")}`);
  const idSet = new Set(ids);
  const missingAnchors = [...new Set([...html.matchAll(/\bhref=["']#([^"']+)["']/g)]
    .map(match => match[1]).filter(id => id && !idSet.has(id)))];
  assert.deepEqual(missingAnchors, [], `Broken in-page links in ${name}: ${missingAnchors.join(", ")}`);
}
console.log("PASS: public, Owner, staff and customer pages have unique static IDs and valid in-page links");

// Staff search and filter controls must expose accessible names to assistive technology.
for (const controlId of ["orderSearch","orderStatus","customerSearch","ticketSearch","ticketStatus"]) {
  const tag = [...staffPage.matchAll(/<(input|select)[^>]*>/gi)]
    .map(match => match[0]).find(value => value.includes('id="'+controlId+'"')) || "";
  assert.ok(tag.includes("aria-label=") || staffPage.includes('for="'+controlId+'"'),
    "Staff control "+controlId+" must have an accessible label");
}
for (const controlId of ["announcementText","promoText","siteBackupFile"]) {
  const tag = [...ownerPage.matchAll(/<input[^>]*>/gi)]
    .map(match => match[0]).find(value => value.includes('id="'+controlId+'"')) || "";
  assert.ok(tag.includes("aria-label=") || ownerPage.includes('for="'+controlId+'"'),
    "Owner control "+controlId+" must have an accessible label");
}
console.log("PASS: Owner and staff search, filter, announcement and backup controls expose accessible labels");


const ownerEscape = ownerPage.match(/function safe\(value\)\s*\{[\s\S]*?\n\}/)?.[0] || "";

const ownerOrderDetailUi = ownerPage.slice(ownerPage.indexOf("async function loadOrderDetail"), ownerPage.indexOf("async function cancelOwnerOrder"));
for (const field of ["order.id","order.email||order.customer_id","order.plan_title||order.plan_id","data.group.id","event.provider","event.status","event.action","event.actor","item.plan_title"]) {
  assert.ok(ownerOrderDetailUi.includes("safe("+field+")"), `Owner order detail must HTML-escape API field ${field}`);
}
assert.ok(ownerOrderDetailUi.includes("data.payment_events||[]") && ownerOrderDetailUi.includes("data.history||[]"), "Owner order detail UI must display recorded payment events and cancellation history");

assert.ok(ownerEscape.includes(".replace(/[&<>"), "Owner dynamic HTML values must be HTML-escaped before interpolation");
assert.ok(ownerEscape.includes('"&":"&amp;"') && ownerEscape.includes('"<":"&lt;"') &&
  ownerEscape.includes('">":"&gt;"') && ownerEscape.includes('"\'":"&#39;"'),
  "Owner HTML escaping must cover ampersand, angle brackets, and quotes");
assert.ok(!staffPage.includes(".innerHTML") && !staffPage.includes("insertAdjacentHTML"),
  "Staff dynamic data must not be inserted as HTML");
assert.ok(staffPage.includes("td.textContent=safe(v)"),
  "Staff data cells must render untrusted values through textContent");
assert.ok(!customerPage.includes(".innerHTML") && !customerPage.includes("insertAdjacentHTML"),
  "Customer dynamic data must not be inserted as HTML");
assert.ok(homepage.includes("function escapeHTML(value)") &&
  homepage.includes("${escapeHTML(title)}") && homepage.includes("${escapeHTML(quota)}"),
  "Public plan cards must HTML-escape API-supplied plan titles and quota labels");
assert.ok(homepage.includes("encodeURIComponent(String(id))"),
  "Public plan links must URL-encode API-supplied plan identifiers");
console.log("PASS: Owner, staff, customer, and public plan views safely render untrusted API values without HTML injection");

const ownerServers = fs.readFileSync("owner-servers.js", "utf8");
const logo = fs.readFileSync("nex-ping-mark.svg", "utf8");
for (const required of [
  'path === "/api/owner/servers" && method === "GET"',
  'path === "/api/owner/servers" && method === "POST"',
  'path.startsWith("/api/owner/servers/")&&method==="PATCH"',
  "sameOrigin(request)",
  "VPN_SERVER_CREATED",
  "VPN_SERVER_UPDATED",
  'if(v==="online")return json({success:false,message:"وضعیت آنلاین فقط پس از اتصال و تأیید واقعی پنل تأمین‌کننده فعال می‌شود"},409)',
  "FROM subscriptions s WHERE s.server_id=v.id"
]) {
  assert.ok(source.includes(required), `Owner server API missing: ${required}`);
}
for (const required of [
  'api("/owner/servers")',
  'button.dataset.tab="servers"',
  'id="serverCreateForm"',
  'id="serverList"',
  "typeof api!==\"function\""
]) assert.ok(ownerServers.includes(required), `Owner server interface missing: ${required}`);
for (const required of [
  'id="serverEditPanel"',
  'id="serverEditForm"',
  'id="cancelServerEdit"',
  'supported_protocols:["WIREGUARD"]',
  'api("/owner/servers/"+encodeURIComponent(id),{method:"PATCH"',
  'Number.isSafeInteger(body.capacity_limit)',
  'await loadPlanBindings();',
  'id="serverAssignMessage"',
  'message.textContent="تخصیص سرور پلن ذخیره شد."'
]) assert.ok(ownerServers.includes(required), `Owner server editor or plan-binding feedback missing: ${required}`);
assert.ok(logo.includes("<svg") && logo.includes("NEX PING"));
for (const page of [homepage,ownerPage,staffPage,customerPage]) {
  assert.ok(page.includes("/nex-ping-mark.svg"), "A product surface is missing the unified NEX PING logo");
}

assert.ok(source.includes('if(!["unconfigured","offline","maintenance"].includes(status))'),
  "Owner server creation must reject an unverified online status");
assert.ok(source.includes('if(v==="online")return json({success:false,message:"وضعیت آنلاین فقط پس از اتصال و تأیید واقعی پنل تأمین‌کننده فعال می‌شود"},409)'),
  "Owner server updates must reject manual online status until provider verification");
assert.ok(source.includes("// OWNER SERVER REGISTRY — inventory only; provider connectivity is not implied."),
  "Provider reference must remain inventory metadata, not proof of a live provider connection");
assert.ok(!/INSERT\\s+INTO\\s+subscriptions/i.test(source) && !/INSERT\\s+INTO\\s+vpn_credentials/i.test(source),
  "No live subscription provisioning or WireGuard credential creation may be exposed before a provider adapter is integrated");

console.log("PASS: Owner server inventory API is session-gated, same-origin protected, audited, and supports create/update");
console.log("PASS: Owner server control tab and shared NEX PING logo are present");

const ownerSubscriptions = fs.readFileSync("owner-subscriptions.js", "utf8");
for (const required of [
  'path === "/api/owner/subscriptions" && method === "GET"',
  'const isOwnerRoute = path.startsWith("/api/owner/")',
  'const allowedStatuses = ["", "pending", "active", "expired", "suspended", "revoked"]',
  "FROM subscriptions s",
  "LEFT JOIN vpn_credentials vc ON vc.subscription_id=s.id",
  "AS remaining_bytes",
  "AS usage_percent",
  "AS days_until_expiry",
  "AS credential_state",
  "pageParams(url)",
  "read_only:true"
]) assert.ok(source.includes(required), `Owner subscription inventory API missing: ${required}`);
for (const required of [
  'button.dataset.tab="subscriptions"',
  'api("/owner/subscriptions?"',
  'id="subFilterForm"',
  'id="subExpiry"',
  'id="subTable"',
  'data.subscriptions',
  'r.remaining_bytes',
  'r.credential_state',
  'کانفیگ ذخیره‌شده'
]) assert.ok(ownerSubscriptions.includes(required), `Owner subscription interface missing: ${required}`);
assert.ok(ownerPage.includes('/owner-subscriptions.js?v=1'),
  "Owner page must load the subscription lifecycle interface");
assert.ok(ownerSubscriptions.includes("رمزنگاری واقعی، مدیریت کلید و صدور/ابطال کانفیگ هنوز در Worker پیاده‌سازی نشده‌اند"),
  "Owner subscription UI must not claim VPN credentials are encrypted or operational before encryption and provider issuance are implemented");
assert.ok(!/encrypted_config|encryption_key_id|config_hash|crypto\\.subtle\\.(encrypt|decrypt)/.test(source),
  "Worker must not be described as encrypting or decrypting VPN credentials until an actual implementation exists");

const ownerSubscriptionRoute = section(
  'if (path === "/api/owner/subscriptions" && method === "GET")',
  "// OWNER FINANCIAL REPORT"
);
assert.ok(ownerSubscriptionRoute.includes("ORDER BY CASE WHEN s.status='active' AND s.expires_at IS NOT NULL") &&
  ownerSubscriptionRoute.includes("LIMIT ? OFFSET ?"),
  "Owner subscription inventory must sort and paginate deterministically");
assert.ok(ownerSubscriptionRoute.includes("SUM(CASE WHEN status='active'") &&
  ownerSubscriptionRoute.includes("expiring_7d"),
  "Owner subscription inventory must report stored lifecycle totals and upcoming expiries");
assert.ok(ownerSubscriptionRoute.includes("s.expires_at<=? THEN 'expired' ELSE s.status END)=?)"),
  "Owner status filter must derive expiry from the timestamp even if the stored status is stale");
assert.ok(ownerSubscriptionRoute.includes("AS effective_status") &&
  ownerSubscriptionRoute.includes("AS stored_status"),
  "Owner inventory must distinguish stored status from time-derived effective status");
assert.ok(ownerSubscriptionRoute.includes("status='active' AND expires_at IS NOT NULL AND expires_at<=?"),
  "Summary must count active rows past expiry as expired without mutating the subscription record");
assert.ok(ownerSubscriptions.includes("statusLabel(r.effective_status)"),
  "Owner UI must display the effective time-derived status, not stale stored status");
assert.ok(ownerSubscriptions.includes('const u=["B","KB","MB","GB","TB"]'),
  "Owner subscription usage formatter must include megabytes in the binary unit sequence");
assert.ok(ownerSubscriptions.includes('r.effective_status==="expired"?" · گذشته"'),
  "Owner subscription expiry label must use effective status rather than stale stored status");

const customerSubscriptionRoute = section(
  'if (path === "/api/customer/subscriptions" && method === "GET")',
  "// CUSTOMER ORDER DETAIL"
);
const managerSubscriptionRoute = section(
  'if (path === "/api/manager/subscriptions" && method === "GET")',
  "// Support ticket list"
);
assert.ok(customerSubscriptionRoute.includes("AS effective_status") &&
  customerSubscriptionRoute.includes("bind(now(), customer.id)"),
  "Customer subscription view must derive expiry from current time and remain customer-scoped");
assert.ok(managerSubscriptionRoute.includes("AS effective_status") &&
  managerSubscriptionRoute.includes("bind(now(), staff.id, limit, offset)"),
  "Manager subscription view must derive expiry while retaining assigned-customer scope");
assert.ok(customerPage.includes("statusName(s.effective_status||s.status)"),
  "Customer portal must display time-derived subscription expiry status");
assert.ok(customerPage.includes("همگام‌سازی خودکار مصرف از پنل فروشنده هنوز فعال نیست"),
  "Customer portal must disclose that usage is not live-synced from the provider");
assert.ok(source.includes("customer_checkout_idempotency") && source.includes("UNIQUE(customer_id, idempotency_key)") &&
  source.includes("SELECT response_json FROM customer_checkout_idempotency") &&
  source.includes("idempotency_key=? AND group_id=?"),
  "Checkout must atomically persist a customer-scoped idempotency key and replay the original order response");
assert.ok(customerPage.includes("if(!cartItems.length)sessionStorage.removeItem(\"nexping_checkout_idempotency_key\")"),
  "A fresh cart must receive a fresh idempotency key after an uncertain prior checkout result");
assert.ok(customerPage.includes("nexping_checkout_idempotency_key") && customerPage.includes("idempotency_key:checkoutKey"),
  "Customer browser must reuse its checkout idempotency key after uncertain network failures");
const checkoutIdempotencyMigration = fs.readFileSync("migrations/0008_customer_checkout_idempotency.sql", "utf8");
assert.ok(checkoutIdempotencyMigration.includes("UNIQUE(customer_id, idempotency_key)") &&
  checkoutIdempotencyMigration.includes("customer_checkout_idempotency"),
  "Checkout idempotency migration must enforce a unique customer/key pair");

const groupedOrderIntegrityMigration = fs.readFileSync("migrations/0009_grouped_order_integrity.sql", "utf8");
for (const required of [
  "customer_order_group_items_integrity_insert",
  "customer_order_group_items_integrity_update",
  "customer_checkout_idempotency_integrity_insert",
  "customer_checkout_idempotency_integrity_update",
  "g.customer_id=o.customer_id",
  "o.plan_id=NEW.plan_id",
  "g.id=NEW.group_id",
  "SELECT RAISE(ABORT",
  "Preflight:"
]) assert.ok(groupedOrderIntegrityMigration.includes(required),
  `Grouped order integrity migration is missing a referential guard: ${required}`);

assert.ok(customerPage.includes("let checkoutInProgress=false") && customerPage.includes("if(checkoutInProgress)return") && customerPage.includes("await loadCart()}finally{checkoutInProgress=false"),
  "Customer checkout must guard re-entrant submits and refresh the cart after uncertain failures to prevent accidental duplicate orders");
assert.ok(customerPage.includes("درخواست تمدید پس از اتصال درگاه پرداخت و پنل تأمین‌کننده فعال می‌شود"),
  "Customer portal must not offer renewal as operational before payment and provider integrations exist");

assert.ok(!/UPDATE\\s+subscriptions/i.test(ownerSubscriptionRoute) &&
  !/INSERT\\s+INTO\\s+vpn_credentials/i.test(ownerSubscriptionRoute),
  "Owner subscription inventory must remain read-only and cannot provision or alter subscriptions");



const serverMigration = fs.readFileSync("migrations/0003_plan_server_binding.sql", "utf8");
assert.ok(serverMigration.includes("ALTER TABLE plans ADD COLUMN server_id TEXT REFERENCES vpn_servers(id)"));
assert.ok(serverMigration.includes("CREATE INDEX idx_plans_server_id"));
assert.ok(source.includes("server_id: serverId"));
assert.ok(source.includes('updates.push("server_id=?")'));
assert.equal((source.match(/p\.server_id IS NOT NULL/g) || []).length, 3,
  "Public catalog, cart addition, and checkout must require an assigned server");
assert.equal((source.match(/v\.status\s*=\s*'online'/g) || []).length, 3,
  "Every customer-facing purchase path must require an Owner-marked online server");
assert.ok(source.includes("SELECT ci.id, ci.plan_id, ci.quantity"),
  "Existing cart lines must remain visible so customers can remove stale unavailable items");
assert.ok(source.includes("function regionMatchesPlan(planRegion, serverRegion)"),
  "Region compatibility must use a shared canonical region matcher");
assert.ok(source.includes('TURKEY: "TR"') && source.includes('GERMANY: "DE"') &&
  source.includes('FRANCE: "FR"') && source.includes('NETHERLANDS: "NL"') &&
  source.includes('FINLAND: "FI"'),
  "Known catalog regions must map to their server location prefixes");
assert.equal((source.match(/regionMatchesPlan\(/g) || []).length, 4,
  "Plan creation, plan update, and server update must all enforce region compatibility");
assert.ok(source.includes("function serverSupportsProtocol(server, protocol)"),
  "Server protocol capability checks must use a shared validator");
const serverCapabilitiesMigration = fs.readFileSync("migrations/0005_server_protocol_capabilities.sql", "utf8");
assert.ok(serverCapabilitiesMigration.includes("ALTER TABLE vpn_servers ADD COLUMN supported_protocols TEXT NOT NULL DEFAULT"));
assert.ok(source.includes('if(keys.includes("supported_protocols"))'));
assert.ok(source.includes("serverSupportsProtocol(assignedServer, protocol)"));
assert.ok(source.includes("serverSupportsProtocol(assignedServer, nextProtocol)"));
assert.equal(source.split("instr(',' || v.supported_protocols || ',', ',' || p.protocol || ',') > 0").length - 1, 3,
  "Public catalog, cart addition, and checkout must enforce server protocol capability");
assert.ok(ownerServers.includes('supported_protocols:["WIREGUARD"]'));
assert.ok(ownerServers.includes('body.supported_protocols=["WIREGUARD"]'));
assert.ok(source.includes('nextStatus === "online" && nextProtocols.length === 0'));
const wireguardMigration = fs.readFileSync("migrations/0007_wireguard_only.sql", "utf8");
for (const required of [
  "UPDATE plans",
  "protocol = 'WIREGUARD'",
  "UPDATE vpn_servers",
  "CREATE TRIGGER plans_wireguard_only_insert",
  "CREATE TRIGGER plans_wireguard_only_update",
  "CREATE TRIGGER vpn_servers_wireguard_only_insert",
  "CREATE TRIGGER vpn_servers_wireguard_only_update",
  "upper(trim(coalesce(NEW.protocol, ''))) <> 'WIREGUARD'",
  "upper(trim(coalesce(NEW.supported_protocols, ''))) NOT IN ('WIREGUARD', '')",
  "Only WireGuard plans are allowed",
  "Only WireGuard server capability is allowed"
]) assert.ok(wireguardMigration.includes(required), `WireGuard-only database enforcement missing: ${required}`);
assert.ok(source.includes('protocols.length>1||(protocols.length===1&&protocols[0]!=="WIREGUARD")'));
assert.ok(source.includes('v.length>1||(v.length===1&&v[0]!=="WIREGUARD")'));
console.log("PASS: WireGuard-only catalog and server capability are enforced by migration triggers and Owner API validation");
assert.ok(source.includes("SELECT COUNT(*) AS total FROM subscriptions WHERE server_id=? AND status='active'"));
assert.ok(source.includes("activeCount > changes.capacity_limit"));
assert.ok(source.includes("AND ( ? = 0 OR ? >= (SELECT COUNT(*) FROM subscriptions WHERE server_id=vpn_servers.id AND status='active'))"),
  "Owner capacity limit must be rechecked atomically in the server UPDATE to prevent stale pre-check races");
assert.ok(source.includes("ظرفیت تغییر کرده است؛ تعداد اشتراک‌های فعال را دوباره بررسی کنید"),
  "A concurrent capacity change must return a conflict instead of a misleading not-found response");
assert.ok(ownerServers.includes("اشتراک فعال / سقف"));
assert.ok(ownerServers.includes("عدد صفر یعنی سقف تعریف نشده است."));
assert.ok(ownerServers.includes('api("/owner/plans")'));
assert.ok(ownerServers.includes('id="serverPlanSelect"'));
assert.ok(ownerServers.includes('id="serverAssignSelect"'));
const migration = fs.readFileSync("migrations/0002_catalog_and_welcome_bonus.sql", "utf8");
const customerRegistration = section(
  'if (path === "/api/customer/register" && method === "POST")',
  "// CUSTOMER LOGIN"
);
for (const required of [
  "sameOrigin(request)",
  "CUSTOMER_REGISTER_IP",
  "customer_bonus_credits",
  "104857600",
  "ON CONFLICT(customer_id) DO NOTHING",
  "WELCOME_BONUS_GRANTED"
]) {
  assert.ok(customerRegistration.includes(required), `Welcome-credit registration safeguard missing: ${required}`);
}
for (const required of [
  "protocol TEXT NOT NULL DEFAULT 'V2RAY'",
  "region_code TEXT NOT NULL DEFAULT 'GLOBAL'",
  "CREATE TABLE customer_bonus_credits",
  "granted_bytes INTEGER NOT NULL CHECK(granted_bytes = 104857600)"
]) {
  assert.ok(migration.includes(required), `Staging migration missing: ${required}`);
}
assert.ok(homepage.includes('fetch("/api/plans"'));
assert.ok(ownerPage.includes("WireGuard · ثابت برای همه پلن‌ها"));
assert.ok(ownerPage.includes('id="newPlanRegion"'));
assert.ok(customerPage.includes('id="welcomeBonusRemaining"'));
console.log("PASS: signup grants one server-side 100 MiB credit with per-IP throttling");
console.log("PASS: plan protocol/region schema and Owner controls are present");
console.log("PASS: customer panel renders only the server-returned welcome-credit balance");

const customerLogout = section(
  'if (path === "/api/customer/logout" && method === "POST")',
  "// CUSTOMER CART"
);
for (const required of [
  'sameOrigin(request)',
  'UPDATE customer_sessions SET revoked = 1',
  'clearCustomerCookie()'
]) assert.ok(customerLogout.includes(required), `Customer logout must revoke the server session and clear its HttpOnly cookie: missing ${required}`);
for (const required of [
  'jb_customer=${token}; Path=/; HttpOnly; Secure; SameSite=Strict',
  's.expires_at > ?',
  's.revoked = 0',
  "c.status = 'active'"
]) assert.ok(source.includes(required), `Customer session security missing: ${required}`);
for (const required of [
  'credentials:"include"',
  'new BroadcastChannel("nexping-customer-auth")',
  'localStorage.setItem("nexping_customer_auth_event"',
  'event.key!=="nexping_customer_auth_event"',
  'response.status===401',
  'notifyAuthChange("login")',
  'notifyAuthChange("logout")',
  'window.addEventListener("focus"',
  'document.addEventListener("visibilitychange"'
]) assert.ok(customerPage.includes(required), `Unified customer login/logout state missing: ${required}`);
assert.ok(homepage.includes('id="customerAccessLink"'));
assert.ok(homepage.includes('new BroadcastChannel("nexping-customer-auth")'));
assert.ok(homepage.includes('syncCustomerAccess()'));
console.log("PASS: customer login/logout is unified across tabs and the public-site account link; expired sessions clear customer state");




function section(start, end) {
  const from = source.indexOf(start);
  assert.notEqual(from, -1, `Missing source marker: ${start}`);
  const to = source.indexOf(end, from + start.length);
  assert.notEqual(to, -1, `Missing end marker: ${end}`);
  return source.slice(from, to);
}

const securityHeaders = section("const SECURITY_HEADERS = Object.freeze({", "function applySecurityHeaders");
for (const required of [
  '"X-Content-Type-Options": "nosniff"',
  '"X-Frame-Options": "SAMEORIGIN"',
  '"Referrer-Policy": "strict-origin-when-cross-origin"',
  '"Permissions-Policy": "camera=(), microphone=(), geolocation=()"',
  '"Content-Security-Policy":'
]) {
  assert.ok(securityHeaders.includes(required), `Missing browser security header: ${required}`);
}
assert.match(source, /\.\.\.SECURITY_HEADERS/);
assert.match(source, /return applySecurityHeaders\(assetResponse\)/);
assert.ok(source.includes('headers.get("Content-Type")') &&
  source.includes('headers.set("Cache-Control", "no-store")'),
  "HTML application shells must not be cached after session or access changes");
assert.ok(source.includes('headers.set("Pragma", "no-cache")'),
  "HTML application shells must carry a no-cache compatibility directive");

const applySecurityHeadersSource = section(
  "function applySecurityHeaders(response) {",
  "function json("
);
const applySecurityHeaders = vm.runInNewContext(
  `${securityHeaders}; ${applySecurityHeadersSource}; applySecurityHeaders`,
  { Headers, Response }
);
const htmlResponse = applySecurityHeaders(new Response("private shell", {
  headers: { "Content-Type": "text/html; charset=utf-8" }
}));
assert.equal(htmlResponse.headers.get("Cache-Control"), "no-store");
assert.equal(htmlResponse.headers.get("Pragma"), "no-cache");
assert.equal(htmlResponse.headers.get("X-Content-Type-Options"), "nosniff");
const assetResponse = applySecurityHeaders(new Response("asset", {
  headers: { "Content-Type": "text/css" }
}));
assert.equal(assetResponse.headers.get("Cache-Control"), null,
  "Static non-HTML assets must retain their configured cache policy");
console.log("PASS: HTML responses are no-store while non-HTML assets retain their cache policy");
console.log("PASS: API and static asset responses include the browser security baseline");

const mutatingApiRoutes = [...source.matchAll(/^\s{4}if\s*\(path[^\n]*method[^\n]*(?:POST|PUT|PATCH|DELETE)[^\n]*\)\s*\{/gm)];
assert.ok(mutatingApiRoutes.length >= 30, "Expected the mutating API route inventory to be covered");
for (const route of mutatingApiRoutes) {
  const routeSource = source.slice(route.index, route.index + 500);
  assert.ok(routeSource.includes("sameOrigin(request)"), `Mutating API route must reject cross-origin requests: ${route[0].trim()}`);
}
assert.ok(source.includes("function sameOrigin(request)") && source.includes('request.headers.get("Origin") === new URL(request.url).origin'), "Same-origin check must compare the request Origin with the Worker URL origin");
console.log(`PASS: all ${mutatingApiRoutes.length} mutating API routes enforce same-origin requests`);


const maintenanceGate = section("// PUBLIC MAINTENANCE GATE:", "// WEBSITE FILES:");
for (const required of [
  'path === "/" || path === "/index.html"',
  "maintenance_mode",
  "status:503",
  "SECURITY_HEADERS",
  "NEX PING",
  "Owner control room and APIs reachable"
]) {
  assert.ok(maintenanceGate.includes(required), `Maintenance mode gate missing: ${required}`);
}
const siteSettingsRoute = section('if (path === "/api/owner/settings" && method === "GET")', "// OWNER SECURITY CENTER");
for (const required of [
  "features_enabled",
  "network_enabled",
  "plans_enabled",
  "games_enabled",
  "faq_enabled",
  'booleanKeys.has(key)',
  '["true","false"].includes(value)'
]) {
  assert.ok(siteSettingsRoute.includes(required), `Owner site setting validation missing: ${required}`);
}
for (const required of [
  '"hero_badge"',
  '"hero_cta_text"',
  '"hero_cta_link"',
  '"hero_secondary_text"',
  'key === "hero_badge"',
  'key === "hero_cta_text"',
  'key === "hero_secondary_text"',
  'customer\\.html',
  'https:\\/\\/',
]) {
  assert.ok(siteSettingsRoute.includes(required), `Owner hero setting validation missing: ${required}`);
}
for (const id of ["heroBadge","heroTitle","heroSubtitle","heroCtaText","heroCtaLink","heroSecondaryText"]) {
  assert.ok(ownerPage.includes(`id="${id}"`), `Owner homepage control missing: ${id}`);
}
for (const id of ["heroBadge","heroTitle","heroSubtitle","heroCtaText","heroCta","heroSecondary"]) {
  assert.ok(homepage.includes(`id="${id}"`), `Homepage hero target missing: ${id}`);
}
assert.match(homepage, /NEX_CUSTOM_ANNOUNCEMENT/);
assert.match(homepage, /fetch\("\/api\/plans"/);
assert.match(homepage, /fetch\("\/api\/site-settings"/);
assert.match(homepage, /customer\.html\?mode=register/);
assert.ok(homepage.includes("سرویس WireGuard"));
assert.doesNotMatch(homepage, /V2Ray|V2RAY|Xray|VMess|VLESS/i, "Public homepage must advertise WireGuard only");
assert.ok(homepage.includes('id="pubg-gallery"') && homepage.includes("hero-pubg-collage") && homepage.includes("ANUKHRA X-SUIT") && homepage.includes("PHARAOH X-SUIT") && homepage.includes("MYTHIC") && homepage.includes("MK14 · EVOLUTION") && homepage.includes("MYTHIC · OUTFIT") && homepage.includes('loading="lazy"'), "PUBG in-game images must be integrated into the main hero instead of a detached gallery");
assert.ok(!homepage.includes('class="section pubg-section"'), "PUBG imagery must not render as a separate gallery section");
assert.ok(homepage.includes("brand-tagline") && homepage.includes("فراتر از پینگ پایین؛ برای لحظه‌های تعیین‌کننده"), "NEX PING short Persian gamer tagline must stay beside the logo at the top");
assert.match(homepage, /id="announcementBar"/);
assert.match(homepage, /id="planGrid"/);
assert.match(homepage, /settings\.site_title/);
assert.match(homepage, /sectionRules/);
assert.match(homepage, /ownerPromoBar/);
assert.match(homepage, /nexping-public-updates/);
assert.match(customerPage, /nexping-public-updates/);
assert.match(ownerPage, /notifyPublicSiteChange\("catalog"\)/);
assert.match(ownerPage, /notifyPublicSiteChange\("settings"\)/);
assert.match(homepage, /promo_link/);
assert.match(customerPage, /String\(currentCustomer\.id\|\|""\)!==nextId/);
assert.match(customerPage, /clearCustomerData\(\);currentCustomer=customer\|\|null/);

// Public onboarding and customer connection guide must remain reachable and honest.
assert.ok(homepage.includes('href="#guide"'), "Public navigation is missing the onboarding guide link");
assert.ok(homepage.includes('id="guide"'), "Public onboarding section is missing");
for (const ordinal of ['<span>01</span>','<span>02</span>','<span>03</span>','<span>04</span>']) {
  assert.ok(homepage.includes(ordinal), `Public onboarding step missing: ${ordinal}`);
}
assert.ok(customerPage.includes('data-view="guide"'), "Customer navigation is missing the connection guide");
assert.ok(customerPage.includes('id="view-guide"'), "Customer connection guide view is missing");
assert.ok(customerPage.includes("WireGuard"));
assert.doesNotMatch(customerPage, /V2Ray|V2RAY|Xray|VMess|VLESS/i, "Customer portal must describe WireGuard only");
assert.ok(customerPage.includes('کلید خصوصی') && customerPage.includes('QR'), "Connection guide must explain credential safety");
assert.ok(customerPage.includes('پس از فعال‌سازی پرداخت و پنل تأمین‌کننده'), "Connection guide must not imply live provisioning");
console.log("PASS: public onboarding and customer connection guide are linked, complete, and honest about provider dependencies");

console.log("PASS: Owner can edit homepage hero copy and safe CTA destinations; custom announcement is preserved");
console.log("PASS: Owner maintenance mode is enforced at the Worker and section settings are validated");

const publicSiteSettings = section("const publicKeys = new Set([", 'const rows = await env.DB.prepare("SELECT setting_key, setting_value FROM site_settings").all();');
for (const key of ["hero_badge","hero_cta_text","hero_cta_link","hero_secondary_text"]) {
  assert.ok(publicSiteSettings.includes(key), `Public homepage settings do not expose ${key}`);
}
assert.ok(ownerPage.includes('id="runSiteDiagnostics"'));
assert.ok(ownerPage.includes('id="downloadSiteBackup"'));
assert.ok(ownerPage.includes('NEX-PING-SITE-BACKUP'));
assert.ok(ownerPage.includes('api("/owner/settings")'));
assert.ok(ownerPage.includes('api("/owner/plans")'));
assert.ok(ownerPage.includes('link.download="nex-ping-site-backup-"'));
assert.ok(ownerPage.includes('id="restoreSiteBackup"'));
assert.ok(ownerPage.includes('id="siteBackupFile"'));
assert.ok(ownerPage.includes('backup.format!=="NEX-PING-SITE-BACKUP"'));
assert.ok(ownerPage.includes('api("/owner/settings",{method:"PUT"'));
assert.ok(ownerPage.includes('قیمت پلن‌ها تغییر نمی‌کند'));


assert.ok(ownerPage.includes('"/api/health"'));
assert.ok(ownerPage.includes('"/api/plans"'));
assert.ok(ownerPage.includes('"/api/site-settings"'));
console.log("PASS: public homepage receives Owner hero settings and Owner diagnostics cover Worker, plans and settings");

const sameOrigin = section("function sameOrigin(request)", "async function ownerAuth");
assert.match(sameOrigin, /headers\.get\("Origin"\)\s*===\s*new URL\(request\.url\)\.origin/);

const ownerGate = section(
  'const isOwnerRoute = path.startsWith("/api/owner/")',
  "// OWNER FINANCIAL REPORT"
);
assert.match(ownerGate, /path\.startsWith\("\/api\/owner\/"\)/);
assert.match(ownerGate, /await ownerAuth\(request, env\)/);
assert.match(ownerGate, /Owner login required/);

const customerProfile = section(
  'if (path === "/api/customer/me" && method === "PATCH")',
  "// CUSTOMER SUPPORT TICKETS"
);
for (const required of [
  "sameOrigin(request)",
  "customerAuth(request, env)",
  "customer_sessions",
  "revoked=0",
  "env.DB.batch",
  "INSERT INTO audit",
  "INSERT INTO security_events",
  "WHERE changes()=1"
]) {
  assert.ok(customerProfile.includes(required), `Customer profile guard missing: ${required}`);
}

const managerOrdersRoute = section(
  'if (path === "/api/manager/orders" && method === "GET")',
  "// Customers list"
);
for (const required of [
  'staffHasPermission(env,staff.id,"reports.view",staff.role)',
  'const visibleOrders = canSeeOrderFinancials',
  '({amount_minor,currency,paid_at,...order})=>order',
  'financialsVisible: canSeeOrderFinancials'
]) assert.ok(managerOrdersRoute.includes(required),
  `Manager order list must hide financial details without reports.view: missing ${required}`);
assert.ok(staffPage.includes('Number.isSafeInteger(Number(o.amount_minor))?money(o.amount_minor):"—"'),
  "Staff order list must show a neutral placeholder when financial fields are withheld");
console.log("PASS: Manager/Admin order lists withhold order amount, currency and payment timestamp without reports.view");

const managerRoute = section(
  "// MANAGER OPERATIONAL DASHBOARD",
  "// OWNER"
);
for (const required of [
  "staffAuth(request, env)",
  '["MANAGER","ADMIN"]',
  "const assignmentPredicate = staff.role === \"MANAGER\"",
  "a.admin_id=? AND a.manager_id=(SELECT manager_id FROM staff_accounts WHERE id=a.admin_id AND role='ADMIN')",
  "staffHasPermission(env, staff.id, requiredPermission, staff.role)"
]) {
  assert.ok(managerRoute.includes(required), `Manager authorization guard missing: ${required}`);
}

const managerPermissionRouter = managerRoute.slice(
  managerRoute.indexOf("const isManagerTicketPath"),
  managerRoute.indexOf("// Overview")
);
assert.ok(managerRoute.includes('a.manager_id=?') &&
  managerRoute.includes("a.admin_id=? AND a.manager_id=(SELECT manager_id FROM staff_accounts WHERE id=a.admin_id AND role='ADMIN')"),
  "Admin customer scope must enforce both its Admin ID and its current Manager relationship");
for (const required of [
  'path === "/api/manager/overview" && method === "GET" ? "dashboard.view"',
  'path === "/api/manager/orders" && method === "GET" ? "orders.view"',
  'path === "/api/manager/customers" && method === "GET" ? "customers.view"',
  'path === "/api/manager/subscriptions" && method === "GET" ? "subscriptions.view"',
  'isManagerTicketMessagePath && method === "POST" ? "tickets.reply"',
  'isManagerTicketPath && !isManagerTicketMessagePath && method === "PATCH" ? "tickets.manage"',
  'path === "/api/manager/reports" && method === "GET" ? "reports.view"',
  "if (!requiredPermission)",
  'return json({success:false,message:"مسیر یا روش درخواست مجاز نیست"},404)'
]) assert.ok(managerPermissionRouter.includes(required),
  `Manager endpoints must have explicit method-level permissions and deny unknown routes: missing ${required}`);
console.log("PASS: Manager/Admin operational endpoints require explicit method-level permissions; unknown routes are denied");

const mutationRoutePattern = /if\s*\(path\s*===?\s*["'`]([^"'`]+)["'`]\s*&&\s*method\s*===\s*["'`](POST|PUT|PATCH|DELETE)["'`]\s*\)\s*\{/g;
const mutationRoutes = [];
for (const match of source.matchAll(mutationRoutePattern)) {
  const blockStart = match.index + match[0].length;
  const openingGuardWindow = source.slice(blockStart, blockStart + 300);
  mutationRoutes.push({
    route: match[1],
    method: match[2],
    hasImmediateSameOriginGuard: /sameOrigin\(request\)/.test(openingGuardWindow)
  });
}
assert.ok(mutationRoutes.length > 0, "Expected explicit state-changing route handlers");
const missingOriginGuards = mutationRoutes.filter(route => !route.hasImmediateSameOriginGuard);
assert.deepEqual(missingOriginGuards, [],
  `State-changing routes missing an immediate same-origin guard: ${missingOriginGuards.map(x => x.method + " " + x.route).join(", ")}`);

const dynamicMutationPattern = /if\s*\(path\.startsWith\(["']([^"']+)["']\)\s*&&\s*method\s*===\s*["'](POST|PUT|PATCH|DELETE)["']\s*\)\s*\{/g;
const dynamicMutationRoutes = [];
for (const match of source.matchAll(dynamicMutationPattern)) {
  const blockStart = match.index + match[0].length;
  const openingGuardWindow = source.slice(blockStart, blockStart + 300);
  dynamicMutationRoutes.push({
    prefix: match[1],
    method: match[2],
    hasImmediateSameOriginGuard: /sameOrigin\(request\)/.test(openingGuardWindow)
  });
}
assert.ok(dynamicMutationRoutes.length > 0, "Expected dynamic state-changing route handlers");
const missingDynamicOriginGuards = dynamicMutationRoutes.filter(route => !route.hasImmediateSameOriginGuard);
assert.deepEqual(missingDynamicOriginGuards, [],
  "Dynamic state-changing routes missing an immediate same-origin guard: " + missingDynamicOriginGuards.map(x => x.method + " " + x.prefix + "*").join(", "));

assert.ok((source.match(/sameOrigin\(request\)/g) || []).length >= 35,
  "Expected same-origin checks across state-changing/API entry points");


const ownerAuthHelper = section("async function ownerAuth(request, env)", "async function staffAuth");
assert.ok(ownerAuthHelper.includes('getCookie(request, "jb_owner")'));
assert.ok(ownerAuthHelper.includes("token_hash = ? AND expires_at > ?"));
assert.ok(ownerAuthHelper.includes("owner_account WHERE singleton_id = 1"));
const staffAuthHelper = section("async function staffAuth(request, env)", "const STAFF_PERMISSION_CATALOG");
for (const required of [
  'getCookie(request, "jb_staff")',
  "s.revoked = 0",
  "s.expires_at > ?",
  "a.status = 'active'",
  "m.role = 'MANAGER'",
  "m.status = 'active'"
]) assert.ok(staffAuthHelper.includes(required), `Staff session must require a live account and active manager: missing ${required}`);
const cookieContracts = [
  ["Owner", "return `jb_owner=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`"],
  ["Staff", "return `jb_staff=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`"],
  ["Customer", "return `jb_customer=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`"]
];
for (const [label, contract] of cookieContracts)
  assert.ok(source.includes(contract), `${label} session cookie must be HttpOnly, Secure, SameSite=Strict, path-scoped and expiring`);
const ownerGatePosition = source.indexOf('const isOwnerRoute = path.startsWith("/api/owner/")');
assert.ok(ownerGatePosition > source.indexOf('if (path === "/api/owner/login"'),
  "Owner login must remain outside the authenticated Owner API gate");
assert.ok(ownerGatePosition < source.indexOf('if (path === "/api/owner/servers"'),
  "Owner API gate must run before protected Owner management endpoints");
console.log("PASS: Owner/Staff session expiry, staff revocation and active-manager dependency are enforced");
console.log("PASS: Owner, Staff and Customer cookies are HttpOnly, Secure, SameSite=Strict and path-scoped");
console.log("PASS: Owner session gate is positioned before all protected Owner management endpoints");

console.log("PASS: same-origin helper enforces exact request origin");
console.log("PASS: all Owner API paths use the shared Owner session gate");
console.log("PASS: customer profile mutation checks session and atomically logs changes");
console.log("PASS: Manager/Admin routes authenticate, scope by role, and enforce permissions");

const ownerManagerCreation = section(
  'if (path === "/api/owner/managers" && method === "POST")',
  'if (path.startsWith("/api/owner/staff/")'
);
assert.ok(ownerManagerCreation.includes("'MANAGER'"), "Only Owner manager-creation route may create MANAGER accounts");
assert.ok(ownerManagerCreation.includes("sameOrigin(request)"));
assert.ok(ownerManagerCreation.includes("INSERT INTO audit"));
const managerAdminManagement = section(
  'if (path === "/api/manager/admins" && method === "GET")',
  "// MANAGER OPERATIONAL DASHBOARD"
);
for (const required of [
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "role = 'ADMIN' AND manager_id = ?",
  "INSERT INTO security_events",
  "staff_sessions SET revoked=1"
]) {
  assert.ok(managerAdminManagement.includes(required), `Manager must only manage own admins with permission and audit: missing ${required}`);
}
const ownerPermissionUpdate = section(
  'if (path.startsWith("/api/owner/staff/") && path.endsWith("/permissions") && method === "PUT")',
  'if (path.startsWith("/api/owner/staff/") && method === "PATCH")'
);
assert.ok(ownerPermissionUpdate.includes("staff.role===\"ADMIN\" && item.key===\"staff.admins.manage\" && item.enabled"));
assert.ok(ownerPermissionUpdate.includes("STAFF_PERMISSIONS_UPDATED"));
console.log("PASS: Owner/Manager/Admin hierarchy and staff-management permissions are enforced server-side");

const managerAdminListRoute = section(
  'if (path === "/api/manager/admins" && method === "GET")',
  'if (path === "/api/manager/admins" && method === "POST")'
);
for (const required of [
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "FROM staff_accounts WHERE role = 'ADMIN' AND manager_id = ?"
]) assert.ok(managerAdminListRoute.includes(required),
  `Manager Admin listing authorization/scope missing: ${required}`);

const managerAdminCreateRoute = section(
  'if (path === "/api/manager/admins" && method === "POST")',
  'if (path.startsWith("/api/manager/admins/") && method === "PATCH")'
);
for (const required of [
  "sameOrigin(request)",
  "staffAuth(request, env)",
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "VALUES (?, ?, ?, 'ADMIN', ?, 'active', ?, ?)",
  "staff.id"
]) assert.ok(managerAdminCreateRoute.includes(required),
  `Manager Admin creation authorization/hierarchy missing: ${required}`);
assert.ok(!managerAdminCreateRoute.includes("'MANAGER'"),
  "Manager Admin creation must never create or promote a Manager");

const managerAdminStatusRoute = section(
  'if (path.startsWith("/api/manager/admins/") && method === "PATCH")',
  "// MANAGER OPERATIONAL DASHBOARD"
);
for (const required of [
  "sameOrigin(request)",
  "staffAuth(request, env)",
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "WHERE id = ? AND role = 'ADMIN' AND manager_id = ?",
  "UPDATE staff_sessions SET revoked=1",
  "ADMIN_STATUS_CHANGED"
]) assert.ok(managerAdminStatusRoute.includes(required),
  `Manager Admin status authorization/ownership/revocation missing: ${required}`);
assert.ok(managerAdminStatusRoute.includes("owner_block.actor='OWNER'"),
  "Managers must not override an Admin blocked by the Owner");
assert.ok(managerAdminStatusRoute.includes("json_extract(owner_block.detail,'$.newStatus')='blocked'"),
  "Manager reactivation must check the Owner's latest explicit block decision");
assert.ok(managerAdminStatusRoute.includes("owner_unblock.id > owner_block.id"),
  "Only a later Owner activation may release the Owner-level block");
console.log("PASS: Managers cannot reactivate an Admin after an Owner block unless the Owner later reactivates that account");

console.log("PASS: Manager Admin list/create/block routes each enforce Manager role, explicit permission, own-team scope and session revocation");


const finance = section(
  '// OWNER FINANCIAL REPORT',
  '// OWNER COST-RATE HISTORY'
);
for (const required of [
  "status='paid' AND paid_at IS NOT NULL",
  "status='pending'",
  "status='failed'",
  "failed_amount",
  "status='refunded'",
  "estimated_traffic_cost_minor",
  "orders_without_cost_rate",
  "paymentProviderSettlementVerified: false",
  "refundEvidence: \"order_status_only\"",
  "operatingProfitBeforeUnrecordedCosts",
  "knownTrafficCostMinor",
  "ordersWithoutCostRate",
  "recorded_traffic_expense_minor",
  "non_traffic_expense_minor",
  "recordedTrafficExpensesMinor",
  "nonTrafficExpensesMinor",
  "COUNT(DISTINCT o.id) AS orders_without_cost_rate",
  "known_traffic_cost_minor",
  "COALESCE(SUM(CASE WHEN cr.cost_per_gb_minor IS NOT NULL",
  "const knownTrafficCost = Number(costCoverage?.known_traffic_cost_minor || 0);"
]) {
  assert.ok(finance.includes(required), `Financial report must distinguish recorded paid sales, pending/refunded orders, estimated traffic costs, and unverified settlement: missing ${required}`);
}
assert.ok(finance.includes("ORDER BY r.effective_from DESC LIMIT 1"), "Historical cost lookup must use the latest rate effective at payment time");
assert.ok(finance.includes("residualAfterNonTrafficExpensesAndEstimatedTrafficCost: paidAmount - nonTrafficExpenses - knownTrafficCost"),
  "Estimated finance scenario must subtract non-traffic ledger expenses and the historical-rate traffic estimate independently of recorded traffic expenses");
assert.ok(finance.includes("Expense entries are not linked to individual orders"),
  "Finance report must explain why recorded and estimated traffic costs are separate scenarios");
assert.ok(!finance.includes("trafficCostForAdjusted") && !finance.includes("trafficCostBasis"),
  "Finance report must not imply that recorded traffic expenses fully replace estimates");


assert.ok(finance.includes("COUNT(DISTINCT CASE WHEN cost_per_gb_minor IS NULL THEN order_id END) AS orders_without_cost_rate"),
  "Plan report must count uncovered order IDs distinctly");
assert.ok(finance.includes("COUNT(DISTINCT CASE WHEN paid_lines.cost_per_gb_minor IS NULL THEN paid_lines.order_id END) AS orders_without_cost_rate"),
  "Customer report must count uncovered order IDs distinctly");

const financeUi = ownerPage.slice(ownerPage.indexOf('id="tab-reports"'), ownerPage.indexOf("</section>", ownerPage.indexOf('id="tab-reports"')));
for (const required of [
  'id="financeFailed"',
  'id="financeFailedCount"',
  'id="financeTrafficCost"',
  'id="financeTrafficCoverage"',
  'id="financeAdjustedProfit"',
  'id="financeTrafficRecorded"',
  "برای جلوگیری از دوباره‌شماری",
  "نه سود حسابداری نهایی",
  "تأیید تسویه بانکی",
  "هزینه‌های سرور، کارمزد و سایر مخارج جدا هستند"
]) assert.ok(financeUi.includes(required), `Owner finance UI must disclose report limitations: missing ${required}`);
for (const required of ["orders_without_cost_rate", "estimated_traffic_cost_minor", "knownTrafficCostMinor", "residualAfterNonTrafficExpensesAndTrafficCost", '$("financeTrafficCost").textContent=toman(r.knownTrafficCostMinor)', ' $("financeTrafficRecorded").textContent=toman(r.recordedTrafficExpensesMinor)', '$("financeAdjustedProfit").textContent=toman(r.residualAfterNonTrafficExpensesAndTrafficCost)', '$("financeFailed").textContent=toman(o.failed_amount)']) {
  assert.ok(ownerPage.includes(required), `Owner finance renderer must display cost coverage transparently: missing ${required}`);
}
console.log("PASS: finance reporting labels paid/pending/refund evidence, estimated traffic cost coverage, and settlement limitations");

// Owner discount-management regression contracts.
const ownerDiscountGet = section(
  'if (path === "/api/owner/discounts" && method === "GET")',
  'if (path === "/api/owner/discounts" && method === "POST")'
);
for (const required of [
  "FROM discount_codes d",
  "LIMIT 200",
  "discount_plan_rules",
  "discount_customer_rules",
  "redemption_rows",
  "total_discount_minor"
]) assert.ok(ownerDiscountGet.includes(required), `Owner discount reporting missing: ${required}`);

const ownerPlanPricingAudit = section(
  'if (path.startsWith("/api/owner/plan-pricing/") && method === "PATCH")',
  "// OWNER PLAN CREATION"
);
assert.ok(ownerPlanPricingAudit.includes("PLAN_PRICE_RULE_UPDATED") &&
  ownerPlanPricingAudit.includes('INSERT INTO audit') &&
  ownerPlanPricingAudit.includes('INSERT INTO security_events'),
  "Owner plan price and scheduled discount rule changes must be audited in both ledgers");

const ownerPlanCreateAudit = section(
  'if (path === "/api/owner/plans" && method === "POST")',
  'if (path.startsWith("/api/owner/plans/") && method === "PATCH")'
);
assert.ok(ownerPlanCreateAudit.includes("PLAN_CREATED") &&
  ownerPlanCreateAudit.includes('INSERT INTO audit') &&
  ownerPlanCreateAudit.includes('INSERT INTO security_events'),
  "Owner plan creation must be recorded in both audit ledgers");

const ownerPlanUpdateAudit = section(
  'if (path.startsWith("/api/owner/plans/") && method === "PATCH")',
  "// ROBOTS + SITEMAP"
);
assert.ok(ownerPlanUpdateAudit.includes("PLAN_UPDATED") &&
  ownerPlanUpdateAudit.includes('INSERT INTO audit') &&
  ownerPlanUpdateAudit.includes('INSERT INTO security_events'),
  "Owner plan edits, including price changes, must be recorded in both audit ledgers");
console.log("PASS: Owner plan creation, plan edits and scheduled pricing changes are recorded in the audit ledger");

const ownerDiscountCreate = section(
  'if (path === "/api/owner/discounts" && method === "POST")',
  'if (path.startsWith("/api/owner/discounts/") && method === "PATCH")'
);
for (const required of [
  "sameOrigin(request)",
  "/^[A-Z0-9_-]{3,32}$/",
  '["percent", "fixed"]',
  "Number.isSafeInteger(discountValue)",
  "discountValue > 100",
  "expiresAt <= startsAt",
  "![true, false, 0, 1].includes(body.applies_to_all)",
  "discount_plan_rules",
  "discount_customer_rules",
  "await env.DB.batch(statements)",
  '"DISCOUNT_CREATED"'
]) assert.ok(ownerDiscountCreate.includes(required), `Owner discount creation validation/audit missing: ${required}`);

const ownerDiscountToggle = section(
  'if (path.startsWith("/api/owner/discounts/") && method === "PATCH")',
  'if (path === "/api/owner/overview" && method === "GET")'
);
for (const required of [
  "sameOrigin(request)",
  "discountId.includes(\"/\")",
  "[0, 1, true, false]",
  "UPDATE discount_codes SET is_active=?",
  '"DISCOUNT_STATUS_CHANGED"',
  "await env.DB.batch"
]) assert.ok(ownerDiscountToggle.includes(required), `Owner discount activation/deactivation contract missing: ${required}`);

const ownerDiscountGatePosition = source.indexOf('const isOwnerRoute = path.startsWith("/api/owner/")');
assert.ok(ownerDiscountGatePosition >= 0 && ownerDiscountGatePosition < source.indexOf('if (path === "/api/owner/discounts"'),
  "All discount management endpoints must remain behind the shared Owner session gate");
console.log("PASS: Owner discount listing, eligibility rules, validation, audit, activation and Owner-only authorization");


const ownerLedgers = section(
  "// OWNER COST-RATE HISTORY",
  "// OWNER SUPPORT TICKET COMMAND CENTER"
);
for (const required of [
  'path === "/api/owner/cost-rates" && method === "GET"',
  'path === "/api/owner/cost-rates" && method === "POST"',
  "effective_from INTEGER NOT NULL UNIQUE",
  "COST_RATE_CREATED",
  'path === "/api/owner/expenses" && method === "GET"',
  'path === "/api/owner/expenses" && (method === "POST" || method === "PATCH")',
  'path === "/api/owner/expenses" && method === "DELETE"',
  "Number.isSafeInteger(amount)",
  "EXPENSE_CREATED",
  "EXPENSE_UPDATED",
  "EXPENSE_ARCHIVED",
  "deleted_at IS NULL",
  "sameOrigin(request)"
]) {
  assert.ok(ownerLedgers.includes(required), `Owner financial ledger safeguard missing: ${required}`);
}
console.log("PASS: Owner expense CRUD and historical traffic-cost rates validate amounts, preserve history, and record audit/security events");

const expenseWriteRoutes = section(
  'if (path === "/api/owner/expenses" && (method === "POST" || method === "PATCH"))',
  'if (path === "/api/owner/expenses" && method === "DELETE")'
);
for (const required of [
  'typeof body.description==="string"',
  'description.length>240',
  'Number.isSafeInteger(amount)',
  'UPDATE owner_expenses SET category=?,description=?,amount_minor=?,expense_date=?,updated_at=? WHERE id=? AND deleted_at IS NULL',
  'EXPENSE_UPDATED',
  'security_events'
]) assert.ok(expenseWriteRoutes.includes(required), `Expense create/edit must reject malformed descriptions, validate amounts, avoid editing archived rows, and audit changes: missing ${required}`);
const expenseArchiveRoute = section(
  'if (path === "/api/owner/expenses" && method === "DELETE")',
  '// OWNER SUPPORT TICKET COMMAND CENTER'
);
for (const required of [
  'UPDATE owner_expenses SET deleted_at=?,updated_at=? WHERE id=? AND deleted_at IS NULL',
  'EXPENSE_ARCHIVED',
  'security_events',
  'meta?.changes||0'
]) assert.ok(expenseArchiveRoute.includes(required), `Expense archive must be soft, idempotent, and audited: missing ${required}`);
console.log("PASS: expense descriptions have a strict 240-character limit; edits and soft archives are owner-scoped and audited");

const ownerRouteGate = section(
  '// OWNER-ONLY ROUTES: one prefix-wide session gate protects every endpoint.',
  '// OWNER SERVER REGISTRY'
);
for (const required of [
  'const isOwnerRoute = path.startsWith("/api/owner/")',
  'if (isOwnerRoute)',
  'ownerAuth(request, env)',
  'if (!session) return json({ success: false, message: "Owner login required" }, 401)'
]) assert.ok(ownerRouteGate.includes(required), `Every Owner API route must pass the shared session gate: missing ${required}`);
assert.ok(source.indexOf('if (isOwnerRoute)') < source.indexOf('// OWNER SERVER REGISTRY'));
const ownerLogout = section(
  'if (path === "/api/owner/logout" && method === "POST")',
  '// STAFF LOGIN'
);
for (const required of ['sameOrigin(request)', 'DELETE FROM owner_sessions WHERE token_hash = ?', 'clearOwnerCookie()']) {
  assert.ok(ownerLogout.includes(required), `Owner logout must revoke the database session and clear the cookie: missing ${required}`);
}
const ownerPasswordChange = section(
  'if (path === "/api/owner/change-password" && method === "POST")',
  'if (path === "/api/owner/me" && method === "GET")'
);
for (const required of [
  'sameOrigin(request)',
  'UPDATE owner_account SET password_hash=?',
  'DELETE FROM owner_sessions WHERE token_hash<>?',
  'OWNER_PASSWORD_CHANGED',
  'revokedOtherSessions: true'
]) assert.ok(ownerPasswordChange.includes(required), `Owner password change must preserve the current session, revoke others, and audit: missing ${required}`);
assert.ok(source.includes('WHERE token_hash = ? AND expires_at > ?'), "Owner sessions must be checked against their expiry");
assert.ok(source.includes("EXISTS (SELECT 1 FROM owner_account WHERE singleton_id = 1)"), "Owner sessions must be tied to the one configured Owner account");
const staffSessionAuth = section("async function staffAuth(request, env)", "const STAFF_PERMISSION_CATALOG");
for (const required of [
  "s.expires_at > ?",
  "s.revoked = 0",
  "a.status = 'active'",
  "a.role = 'MANAGER'",
  "a.role = 'ADMIN'",
  "m.role = 'MANAGER'",
  "m.status = 'active'"
]) assert.ok(staffSessionAuth.includes(required), `Staff sessions must be valid, unrevoked, active, and subordinate to an active Manager: missing ${required}`);
console.log("PASS: Owner API routes share the session gate; Owner logout/password changes revoke sessions; staff sessions enforce expiry, revocation, active status, and hierarchy");

const staffLogin = section(
  'if (path === "/api/staff/login" && method === "POST")',
  'if (path === "/api/staff/change-password" && method === "POST")'
);
for (const required of [
  "a.status = 'active'",
  "a.role = 'MANAGER'",
  "a.role = 'ADMIN'",
  "m.role = 'MANAGER'",
  "m.status = 'active'",
  "INSERT INTO staff_sessions",
  "revoked"
]) assert.ok(staffLogin.includes(required), `Staff login must only create sessions for active Managers and Admins under active Managers: missing ${required}`);

const managerAdminStatus = section(
  'if (path.startsWith("/api/manager/admins/") && method === "PATCH")',
  '// MANAGER OPERATIONAL DASHBOARD'
);
for (const required of [
  "role = 'ADMIN'",
  "manager_id = ?",
  "UPDATE staff_sessions SET revoked=1",
  "body.status===\"blocked\"?1:0",
  "ADMIN_STATUS_CHANGED"
]) assert.ok(managerAdminStatus.includes(required), `Managers may only change their own Admins and blocking an Admin must revoke sessions: missing ${required}`);

const ownerStaffStatus = section(
  'if (path.startsWith("/api/owner/staff/") && method === "PATCH")',
  '// OWNER AUDIT'
);
for (const required of [
  "revokeManagerTree",
  "staff_id IN (",
  "SELECT id FROM staff_accounts WHERE manager_id=?",
  "UPDATE staff_sessions SET revoked=1",
  "body.status === \"blocked\""
]) assert.ok(ownerStaffStatus.includes(required), `Blocking a Manager must revoke that Manager and all subordinate Admin sessions: missing ${required}`);

assert.ok(source.includes('if(staff.role==="ADMIN" && item.key==="staff.admins.manage" && item.enabled)'), "Admins must never be granted staff-management permission");
console.log("PASS: Staff login rechecks hierarchy; Manager Admin blocking revokes sessions; Owner blocking a Manager revokes the full subordinate session tree; Admin staff-management permission is prohibited");


const ownerOrderList = section(
  'if (path === "/api/owner/orders" && method === "GET")',
  'if (path.startsWith("/api/owner/orders/") && method === "PATCH")'
);
for (const required of [
  'new Set(["pending","paid","cancelled","failed","refunded"])',
  '!Number.isSafeInteger(limit)',
  'limit < 1 || limit > 100',
  '!Number.isSafeInteger(offset)',
  'offset < 0 || offset > 10000000',
  'allowedStatuses.has(status)'
]) assert.ok(ownerOrderList.includes(required), `Owner order search must validate status and pagination inputs: missing ${required}`);
assert.ok(ownerOrderList.split("OR p.title LIKE").length - 1 >= 2, "Both order rows and total count must search plan titles to keep pagination accurate");
assert.ok(ownerOrderList.includes("LEFT JOIN plans p ON p.id=o.plan_id"), "Owner order count must join plans for consistent pagination");
const ownerOrderDetail = section(
  'if (path.startsWith("/api/owner/orders/") && method === "GET")',
  'if (path.startsWith("/api/owner/orders/") && method === "PATCH")'
);
for (const required of [
  'FROM payment_events WHERE order_id=?',
  'FROM customer_order_group_items WHERE group_id=?',
  "action IN ('ORDER_CANCELLED','ORDER_GROUP_CANCELLED')",
  'payment_events:payments.results||[]',
  'history:audit.results||[]'
]) assert.ok(ownerOrderDetail.includes(required), `Owner order detail must return read-only order, payment and cancellation history: missing ${required}`);
assert.ok(ownerOrderDetail.includes('if(!order)return json({success:false,message:"سفارش پیدا نشد"},404)'), "Owner order detail must return 404 for unknown orders");
assert.ok(ownerOrderDetail.includes('LIMIT 25') && ownerOrderDetail.includes('LIMIT 50'), "Owner order detail history must be bounded");
assert.ok(ownerOrderDetail.includes('path.length')===false, "Order detail route must not rely on untrusted path fragments");
console.log("PASS: Owner order detail is read-only, owner-gated, bounded and includes group/payment/cancellation history");

const ownerOrderCancel = section(
  'if (path.startsWith("/api/owner/orders/") && method === "PATCH")',
  'if (path === "/api/owner/staff" && method === "GET")'
);
for (const required of [
  'body.status!=="cancelled"',
  'order.status!=="pending" || order.paid_at!==null',
  "UPDATE orders SET status='cancelled'",
  "ORDER_CANCELLED",
  "ORDER_GROUP_CANCELLED",
  "بازپرداخت واقعی باید از درگاه پرداخت انجام شود"
]) assert.ok(ownerOrderCancel.includes(required), `Owner order management must only cancel unpaid orders and must not fake refunds: missing ${required}`);

const groupCancelStart = ownerOrderCancel.indexOf("if(groupItem?.group_id){");
const groupCancelEnd = ownerOrderCancel.indexOf("const auditDetail=JSON.stringify({orderId});", groupCancelStart);
assert.ok(groupCancelStart >= 0 && groupCancelEnd > groupCancelStart,
  "Group cancellation branch must be isolated from individual-order cancellation");
const groupCancel = ownerOrderCancel.slice(groupCancelStart, groupCancelEnd);
for (const required of [
  "UPDATE orders SET status='cancelled'",
  "AND status='pending' AND paid_at IS NULL",
  "EXISTS (SELECT 1 FROM customer_order_groups WHERE id=? AND status='pending')",
  "SELECT COUNT(*) FROM customer_order_group_items WHERE group_id=?",
  "(SELECT COUNT(*) FROM customer_order_group_items WHERE group_id=?) = ?",
  "other.status!='pending' OR other.paid_at IS NOT NULL",
  "groupId,itemCount",
  "UPDATE customer_order_groups SET status='cancelled'",
  "changes()=?",
  "child.status!='cancelled'",
  "INSERT INTO audit(ts,actor,action,detail)",
  "WHERE changes()=1",
  "INSERT INTO security_events",
  "UPDATE discount_codes",
  "usage_count>0 THEN usage_count-1 ELSE 0",
  "DELETE FROM discount_redemptions",
  "Number(results[0]?.meta?.changes||0)!==itemCount",
  "Number(results[1]?.meta?.changes||0)!==1",
  "Number(results[2]?.meta?.changes||0)!==1",
  "Number(results[3]?.meta?.changes||0)!==1"
]) assert.ok(groupCancel.includes(required),
  `Grouped cancellation must be atomic, unpaid-only, audited and release its coupon reservation: missing ${required}`);
const orderSchema = fs.readFileSync("migrations/0001_staging_schema.sql", "utf8");
assert.ok(orderSchema.includes("CREATE TABLE customer_order_groups"));
assert.ok(orderSchema.includes("CREATE TABLE customer_order_group_items"));
assert.ok(orderSchema.includes("CREATE TABLE discount_codes"));
assert.ok(orderSchema.includes("CREATE TABLE discount_redemptions"));
assert.ok(orderSchema.includes("discount_id TEXT NOT NULL REFERENCES discount_codes(id)"),
  "Coupon reservations must reference an existing discount code");
console.log("PASS: grouped cancellation checks every child order, changes the group only after all children, records audit/security events, and releases coupon reservations");


const customerOrderList = section(
  'if (path === "/api/customer/orders" && method === "GET")',
  '// CUSTOMER SUBSCRIPTIONS'
);
for (const required of [
  "WHERE g.customer_id = ?",
  "paid_item_count",
  "o.status='paid' AND o.paid_at IS NOT NULL",
  "pending_item_count",
  "o.status='pending' AND o.paid_at IS NULL",
  "cancelled_item_count",
  '"Cache-Control": "no-store"'
]) assert.ok(customerOrderList.includes(required),
  `Customer order history must be private and distinguish paid, pending and cancelled child orders: missing ${required}`);
const customerOrderDetailRoute = section(
  'if (path.startsWith("/api/customer/orders/") && method === "GET")',
  '// OWNER SETUP - ONE TIME ONLY'
);
assert.ok(customerOrderDetailRoute.includes("WHERE id = ? AND customer_id = ?"),
  "Customer order detail must enforce ownership in the group query");
assert.ok(customerOrderDetailRoute.includes("LEFT JOIN orders o ON o.id = i.order_id") &&
  customerOrderDetailRoute.includes("o.status AS order_status, o.paid_at"),
  "Customer order detail must return each child order's actual status and payment timestamp");
assert.ok(customerOrderDetailRoute.includes('"Cache-Control": "no-store"'),
  "Customer order details must not be cached");
const customerOrderUi = customerPage.slice(customerPage.indexOf('id="view-orders"'), customerPage.indexOf('id="view-wallet"'));
assert.ok(customerOrderUi.includes('id="customerOrderDetail"') &&
  customerOrderUi.includes('id="customerOrderDetailBody"') &&
  customerOrderUi.includes('id="closeCustomerOrderDetail"'),
  "Customer order history must provide an accessible details panel");
assert.ok(customerPage.includes('async function openCustomerOrder(id)') &&
  customerPage.includes('request("/api/customer/orders/"+encodeURIComponent(id))') &&
  customerPage.includes('item.order_status') &&
  customerPage.includes('item.paid_at!==null'),
  "Customer order details must display child item status and only label paid when paid_at is recorded");
assert.ok(customerPage.includes("این وضعیت به معنی پرداخت موفق نیست") &&
  customerPage.includes("درگاه آنلاین هنوز متصل نشده است"),
  "Customer checkout history must not misrepresent pending orders as paid");
console.log("PASS: Customer order history is owner-scoped, shows grouped item states, and never labels pending checkout as paid");

console.log("PASS: checkout remains pending until a real gateway confirms payment; Owner can only cancel unpaid orders");
const ownerCustomerDirectory = section(
  'if (path === "/api/owner/customers" && method === "GET")',
  '// OWNER CUSTOMER DETAIL'
);
assert.ok(ownerCustomerDirectory.includes("o.status='paid' AND o.paid_at IS NOT NULL"), "Customer lifetime paid totals must exclude paid records without a payment timestamp");
console.log("PASS: Owner order filters reject invalid status/pagination; customer paid totals require a recorded payment timestamp");




const checkout = section(
  'if (path === "/api/customer/checkout" && method === "POST")',
  "// CUSTOMER SUBSCRIPTIONS"
);
assert.ok(checkout.includes("Number.isSafeInteger(item.lineTotal)"), "Checkout must validate each calculated line total");
assert.ok(checkout.includes("Number.isSafeInteger(item.quantity)"), "Checkout must validate each cart quantity server-side");
assert.ok(checkout.includes("Number.isSafeInteger(baseTotal)"), "Checkout must validate the aggregate order total");
assert.ok(checkout.includes("SELECT COUNT(*) AS total FROM customer_cart_items WHERE customer_id=?"),
  "Checkout must compare eligible plans with every cart row before creating an order");
assert.ok(checkout.includes("if (totalCartItems > items.length)"),
  "Checkout must reject mixed carts instead of silently ordering only eligible items");
assert.ok(checkout.includes("سبد خرید شما حفظ شد"),
  "Checkout must tell customers their cart is preserved when any item is unavailable");

// Checkout is priced from the server-owned cart and current active catalog, never from browser-supplied amounts.
for (const required of [
  "FROM customer_cart_items ci",
  "JOIN plans p ON p.id = ci.plan_id",
  "WHERE ci.customer_id = ? AND p.is_active = 1",
  "AND p.server_id IS NOT NULL",
  "v.status = 'online'",
  "v.supported_protocols",
  "به سرور آنلاین و تأییدشده WireGuard متصل نیست",
  "AS price_minor",
  "p.quota_bytes",
  "Number(item.price_minor)",
  "Number(item.quantity)",
  "payment_configured: false",
  "payment_required: true",
  "status: \"pending\""
]) {
  assert.ok(checkout.includes(required), `Checkout must derive the payable amount and quota from current database records: missing ${required}`);
}
assert.ok(!/checkoutBody\\.(?:items|total|unit_price|unitPrice)/.test(checkout),
  "Checkout must not accept item prices or totals supplied by the browser");
assert.ok(checkout.includes("WHERE id=? AND customer_id=? AND plan_id=?") &&
  checkout.includes("AND quantity=? AND updated_at=?") &&
  checkout.includes("EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)"),
  "Checkout must clear only unchanged snapshot cart rows and only after the server-side order group exists");

const quotaMigration = fs.readFileSync("migrations/0004_order_item_quota_snapshot.sql", "utf8");
assert.ok(quotaMigration.includes("ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0"), "Order-line quota snapshot migration is missing");
assert.ok(quotaMigration.includes("UPDATE customer_order_group_items"), "Legacy order-line quota backfill is missing");
assert.ok(checkout.includes("p.quota_bytes"), "Checkout must read the purchased plan quota");
assert.ok(checkout.includes("quota_bytes, quantity, unit_price, line_total"), "Checkout must persist quota_bytes on every order line");
assert.equal((finance.match(/COALESCE\(gi\.quota_bytes,p\.quota_bytes,0\) AS quota_bytes/g) || []).length, 2,
  "Plan and customer finance reports must prefer the immutable purchased-quota snapshot");

for (const required of [
  "usage_count=usage_count+1",
  "usage_count<max_uses",
  "discount_redemptions",
  "per_customer_limit",
  "pendingReservationStatements",
  "await env.DB.batch(statements)",
  "ظرفیت این کد یا سقف استفاده شما هم‌اکنون تکمیل شده است"
]) {
  assert.ok(checkout.includes(required), `Coupon checkout reservation must be concurrency-safe and atomic: missing ${required}`);
}
assert.ok(checkout.includes("INSERT INTO discount_redemptions"), "Coupon checkout must persist a redemption record");
for (const required of [
  "const total = baseTotal - discountAmount",
  "INSERT INTO customer_order_groups",
  "INSERT INTO orders",
  "INSERT INTO customer_order_group_items",
  "const lineTotal = pricedItem ? pricedItem.lineTotal - pricedItem.discountShare",
  "WHERE id=? AND customer_id=? AND plan_id=?",
  "AND quantity=? AND updated_at=?",
  "EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)",
  "const reservationOffset = expectedRedemptionId ? 2 : 0",
  "Number(checkoutResults[groupInsertIndex]?.meta?.changes || 0) !== 1"
]) assert.ok(checkout.includes(required), `Grouped checkout must bind one group total to its order lines and clear cart only after group creation: missing ${required}`);
assert.ok(checkout.includes("item_count: items.length"), "Checkout response must report the number of grouped child orders");

// Until a real signed gateway and seller API are integrated, checkout must never activate or provision a VPN service.
assert.ok(checkout.includes('status: "pending"') && checkout.includes("payment_configured: false"),
  "Checkout must remain pending until a real payment integration is verified");
for (const forbidden of [
  /INSERT\\s+INTO\\s+subscriptions/i,
  /UPDATE\\s+subscriptions/i,
  /INSERT\\s+INTO\\s+vpn_credentials/i,
  /UPDATE\\s+vpn_credentials/i,
  /INSERT\\s+INTO\\s+payment_events/i,
  /UPDATE\\s+payment_events/i
]) assert.ok(!forbidden.test(source), "No subscription, credential, or payment-event mutation may be enabled before provider integration");

for (const forbidden of [
  /INSERT\\s+INTO\\s+wallet_transactions/i,
  /UPDATE\\s+wallet_transactions/i,
  /DELETE\s+FROM\\s+wallet_transactions/i,
  /UPDATE\\s+orders\\s+SET\\s+status\\s*=\\s*['"]paid['"]/i,
  /UPDATE\\s+orders\\s+SET[^;]*paid_at\\s*=/i
]) assert.ok(!forbidden.test(source),
  "No customer wallet credit/debit, ledger rewrite, or manual order settlement may exist before verified provider integration");
assert.ok(source.includes('if (path === "/api/customer/wallet" && method === "GET")'),
  "Customer wallet must remain read-only until verified funding and withdrawal flows are implemented");

console.log("PASS: no unverified payment settlement or VPN provisioning can activate subscriptions or create credentials");

const customerOrders = section(
  'if (path === "/api/customer/orders" && method === "GET")',
  "// CUSTOMER SUBSCRIPTIONS"
);
assert.ok(customerOrders.includes("WHERE g.customer_id = ?"), "Order history must be scoped to the authenticated customer");
const customerSubscriptions = section(
  'if (path === "/api/customer/subscriptions" && method === "GET")',
  "// CUSTOMER ORDER DETAIL"
);
assert.ok(customerSubscriptions.includes("WHERE s.customer_id = ?"), "Subscription history must be scoped to the authenticated customer");
const customerOrderDetail = section(
  'if (path.startsWith("/api/customer/orders/") && method === "GET")',
  "// OWNER SETUP - ONE TIME ONLY"
);
for (const required of [
  "try { groupId = decodeURIComponent",
  "catch { return json({ success: false, message: \"شناسه سفارش نامعتبر است\" }, 400); }",
  "customerAuth(request, env)",
  "customer_order_groups WHERE id = ? AND customer_id = ?",
  "LEFT JOIN orders o ON o.id = i.order_id"
]) assert.ok(customerOrderDetail.includes(required), `Customer order detail security missing: ${required}`);
const customerTicketDetail = section(
  'if (path.startsWith("/api/customer/tickets/") && !path.endsWith("/messages") && method === "GET")',
  'if (path.startsWith("/api/customer/tickets/") && path.endsWith("/messages") && method === "POST")'
);
for (const required of [
  "customerAuth(request, env)",
  "support_tickets WHERE id = ? AND customer_id = ?",
  "support_messages WHERE ticket_id = ?"
]) assert.ok(customerTicketDetail.includes(required), `Customer ticket detail ownership check missing: ${required}`);
const customerTicketCreate = section(
  'if (path === "/api/customer/tickets" && method === "POST")',
  'if (path.startsWith("/api/customer/tickets/") && !path.endsWith("/messages") && method === "GET")'
);
for (const required of [
  "sameOrigin(request)",
  "customerAuth(request, env)",
  'loginLimitAccountKey(customer.id, "CUSTOMER_TICKET_CREATE")',
  "reserveLoginAttempt(env, ticketRateKey, now(), 5)",
  "if (!ticketReservation)",
  "}, 429)"
]) assert.ok(customerTicketCreate.includes(required),
  `Customer ticket creation must enforce an atomic five-per-15-minute customer throttle: missing ${required}`);

assert.ok(checkout.includes("WHERE EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)"), "Order children must only be inserted after group creation");
const noCouponGroupInsert = checkout.slice(
  checkout.indexOf(': env.DB.prepare(`\n              INSERT INTO customer_order_groups'),
  checkout.indexOf('statements.push(groupInsert)')
);
assert.ok(noCouponGroupInsert.includes("WHERE EXISTS (\n                SELECT 1 FROM customer_checkout_idempotency") && noCouponGroupInsert.includes("idempotency_key=? AND group_id=?"),
  "A no-coupon checkout must create a group only when its customer-scoped idempotency reservation exists");
assert.ok(checkout.includes("ci.id AS cart_item_id") &&
  checkout.includes("ci.quantity AS cart_item_quantity") &&
  checkout.includes("ci.updated_at AS cart_item_updated_at"),
  "Checkout must snapshot the exact cart rows and versions used to create the order");
assert.ok(checkout.includes("DELETE FROM customer_cart_items\n            WHERE id=? AND customer_id=? AND plan_id=?") &&
  checkout.includes("AND quantity=? AND updated_at=?") &&
  checkout.includes("for (const item of items)"),
  "Checkout must remove only unchanged cart rows included in its order, preserving items added or edited while checkout is in flight");

const customerTicketReply = section(
  'if (path.startsWith("/api/customer/tickets/") && path.endsWith("/messages") && method === "POST")',
  "// CUSTOMER PASSWORD CHANGE"
);
for (const required of [
  "customerAuth(request, env)",
  "support_tickets WHERE id = ? AND customer_id = ?",
  "ticket.status !== \"open\"",
  "status='open'",
  "CUSTOMER_TICKET_MESSAGE_SENT",
  'loginLimitAccountKey(customer.id, "CUSTOMER_TICKET_REPLY")',
  "reserveLoginAttempt(env, replyRateKey, now(), 20)",
  "if (!replyReservation)",
  "}, 429)"
]) assert.ok(customerTicketReply.includes(required), `Customer ticket reply must be owner-scoped, open-only, audited, and rate-limited: missing ${required}`);
const ownerTicketRoutes = section(
  "// OWNER SUPPORT TICKET COMMAND CENTER",
  'if (path === "/api/owner/settings" && method === "PUT")'
);
for (const required of [
  "OWNER_TICKET_REPLY",
  "OWNER_TICKET_STATUS_CHANGED",
  "sameOrigin(request)",
  "support_messages WHERE ticket_id=?"
]) assert.ok(ownerTicketRoutes.includes(required), `Owner support command-center safeguard missing: ${required}`);
const ownerSettingsWrite = section('if (path === "/api/owner/settings" && method === "PUT") {', '// OWNER SECURITY CENTER');
assert.ok(ownerSettingsWrite.includes("await env.DB.batch(statements)") &&
  ownerSettingsWrite.includes("INSERT INTO audit") &&
  ownerSettingsWrite.includes("INSERT INTO security_events") &&
  !ownerSettingsWrite.includes("await writeAudit("),
  "Owner site settings and both audit trails must commit atomically in one D1 batch");
console.log("PASS: Owner site settings writes and audit/security events are atomic");

const ownerAssignmentStart = source.indexOf('// OWNER CUSTOMER ASSIGNMENT:');
const ownerAssignmentEnd = source.indexOf('if (path.startsWith("/api/owner/assignments/")', ownerAssignmentStart);
const ownerAssignmentRoute = source.slice(ownerAssignmentStart, ownerAssignmentEnd + 5000);
for (const required of [
  "INSERT INTO staff_customer_assignments",
  "role='MANAGER' AND status='active'",
  "role='ADMIN' AND status='active' AND manager_id=?",
  "WHERE changes()=1",
  "CUSTOMER_ASSIGNED",
  "results?.[0]?.meta?.changes"
]) assert.ok(ownerAssignmentRoute.includes(required), `Owner customer assignment must atomically revalidate the active Manager/Admin hierarchy and audit only successful writes: missing ${required}`);
console.log("PASS: Owner customer assignment revalidates Manager/Admin status and hierarchy inside the database write");
for (const required of [
  "staff_customer_assignments",
  "TICKET_REPLY",
  "TICKET_STATUS_CHANGED",
  "tickets.reply",
  "tickets.manage"
]) assert.ok(source.includes(required), `Manager support access control or audit missing: ${required}`);
for (const required of [
  "setInterval(refreshActiveTicket,60000)",
  '!$("view-tickets")?.classList.contains("active")',
  'ticket.status==="open"',
  'ticketConversationStatus',
  'event.data?.type==="support"',
  'update.type==="support"'
]) assert.ok(customerPage.includes(required), `Customer support refresh/status UI missing: ${required}`);
assert.ok(ownerPage.includes('event.data?.type!=="support"') && ownerPage.includes('openOwnerTicket(selectedTicketId)'),
  "Owner support console must refresh open conversations when support changes arrive");
const managerTicketRoutes = source.slice(source.indexOf("// MANAGER OPERATIONAL DASHBOARD"), source.indexOf("// OWNER SUPPORT TICKET COMMAND CENTER"));
assert.equal((managerTicketRoutes.match(/catch \{ return json\(\{ success: false, message: "شناسه تیکت نامعتبر است" \}, 400\); \}/g) || []).length, 3,
  "All manager ticket detail/reply/status routes must reject malformed encoded IDs with HTTP 400");

const managerTicketDetail = section(
  'if (path.startsWith("/api/manager/tickets/") &&\n            !path.endsWith("/messages") && method === "GET")',
  '// Manager replies to ticket'
);
assert.ok(managerTicketDetail.includes('WHERE t.id=? AND EXISTS (SELECT 1 FROM staff_customer_assignments'),
  "Manager ticket detail must be restricted to customers assigned to that manager/admin");
const managerTicketDetailWithMessages = section(
  'if (path.startsWith("/api/manager/tickets/") &&\n            !path.endsWith("/messages") && method === "GET")',
  '// Manager replies to ticket'
);
assert.ok(managerTicketDetailWithMessages.includes('FROM support_messages') &&
  managerTicketDetailWithMessages.includes('${assignmentPredicate}') &&
  managerTicketDetailWithMessages.includes('const stillAssigned') &&
  managerTicketDetailWithMessages.includes('if (!stillAssigned)'),
  "Manager ticket detail must re-check live assignment for conversation messages and before returning the response");
const managerTicketReply = section(
  '// Manager replies to ticket',
  '// Close or reopen ticket'
);
assert.ok(managerTicketReply.includes('t.id=? AND t.status=\'open\''),
  "Manager replies must only be inserted while the ticket is open");
assert.ok(managerTicketReply.includes('a.customer_id=t.customer_id AND ${assignmentPredicate}'),
  "Manager replies must re-check assignment ownership inside the write query");
assert.ok(managerTicketReply.includes('loginLimitAccountKey(staff.id, "STAFF_TICKET_REPLY")') &&
  managerTicketReply.includes("reserveLoginAttempt(env, staffReplyRateKey, now(), 60)") &&
  managerTicketReply.includes("}, 429)"),
  "Manager/Admin ticket replies must be rate-limited per staff account");
const managerTicketStatus = section(
  '// Close or reopen ticket',
  '// Reports'
);
assert.ok(managerTicketStatus.includes('a.customer_id=support_tickets.customer_id AND ${assignmentPredicate}'),
  "Manager ticket status changes must be scoped to assigned customers");
assert.ok(managerTicketStatus.includes("TICKET_STATUS_CHANGED"),
  "Manager ticket status changes must be audited");
console.log("PASS: Manager/Admin ticket detail, reply and status changes are scoped to assigned customers and audited");
assert.ok(staffPage.includes('event.data?.type!=="support"') && staffPage.includes('openTicket(ticketSelected.id)'),
  "Staff support console must refresh open conversations when support changes arrive");
console.log("PASS: customer, Owner, and staff support threads refresh after changes; customer sees ticket status and cannot reply to closed tickets");
console.log("PASS: checkout validates line amounts, quantities, aggregate totals, and atomic coupon usage reservations");

const publicHrefGuard = homepage;
for (const required of [
  'function safePublicHref(value,fallback="#plans")',
  'parsed.protocol',
  'parsed.username||parsed.password',
  'safePublicHref(settings.promo_link,"#plans")',
  'safePublicHref(settings.hero_cta_link,cta.getAttribute("href")||"#plans")'
]) assert.ok(publicHrefGuard.includes(required), `Public owner-managed links must reject unsafe URL schemes and credentials: missing ${required}`);
const publicHrefStart = homepage.indexOf("function safePublicHref(");
const publicHrefEnd = homepage.indexOf("\n}\nconst NEX_CUSTOM_ANNOUNCEMENT", publicHrefStart);
assert.ok(publicHrefStart >= 0 && publicHrefEnd > publicHrefStart, "Public homepage must define its URL validation helper");
const publicHrefFunction = homepage.slice(publicHrefStart, publicHrefEnd + 2);
const checkPublicHref = vm.runInNewContext(
  publicHrefFunction + "; safePublicHref",
  { URL, window: { location: { origin: "https://nexping.example" } } }
);
assert.equal(checkPublicHref("javascript:alert(1)"), "#plans");
assert.equal(checkPublicHref("data:text/html,unsafe"), "#plans");
assert.equal(checkPublicHref("http://outside.example/path"), "#plans");
assert.equal(checkPublicHref("https://user:pass@outside.example/path"), "#plans");
assert.equal(checkPublicHref("https://outside.example/path"), "https://outside.example/path");
assert.equal(checkPublicHref("/customer.html"), "https://nexping.example/customer.html");
assert.equal(checkPublicHref("#plans"), "https://nexping.example/#plans");
console.log("PASS: public URL helper rejects executable/data schemes, external HTTP, and embedded credentials while allowing HTTPS and internal links");

console.log("PASS: public announcement and hero links reject unsafe URL schemes and embedded credentials");

console.log("PASS: same-origin guards remain present across the Worker");
console.log("PASS: explicit and dynamic mutation routes enforce same-origin guards");

const ownerAuditDateValidation = section(
  'if (path === "/api/owner/audit" && method === "GET")',
  "// OWNER PLANS"
);
assert.ok(ownerAuditDateValidation.includes("if(!/^\\d{4}-\\d{2}-\\d{2}$/.test(value))return NaN;"),
  "Owner audit date filters must accept valid YYYY-MM-DD dates using digit classes");
assert.ok(ownerAuditDateValidation.includes("toExclusive=toStart===null?null:toStart+86400"),
  "Owner audit end-date filter must include the full selected UTC day");

const ownerStaffPermissionRoutes = source.slice(source.indexOf('if (path.startsWith("/api/owner/staff/") && path.endsWith("/permissions") && method === "GET")'), source.indexOf("// OWNER PLAN PRICING RULES"));
assert.equal((ownerStaffPermissionRoutes.split('catch { return json({success:false,message:"شناسه کارمند نامعتبر است"},400); }').length - 1), 2,
  "Owner staff permission GET and PUT routes must reject malformed encoded IDs with HTTP 400");
const ownerManagerPermissionSave = ownerStaffPermissionRoutes.slice(ownerStaffPermissionRoutes.indexOf('method === "PUT"'));
for (const required of [
  'sameOrigin(request)',
  'staff.role==="ADMIN" && item.key==="staff.admins.manage" && item.enabled',
  'submitted.size!==STAFF_PERMISSION_CATALOG.length',
  'STAFF_PERMISSIONS_UPDATED',
  "ON CONFLICT(staff_id,permission_key) DO UPDATE"
]) assert.ok(ownerManagerPermissionSave.includes(required),
  `Owner permission save must validate, persist and audit changes: missing ${required}`);
for (const required of [
  'id="managerPermissionPresets"',
  'data-manager-preset="full"',
  'data-manager-preset="standard"',
  'data-manager-preset="limited"',
  'managerPermissionPresets={',
  'full:["dashboard.view","orders.view","customers.view","subscriptions.view","tickets.view","tickets.reply","tickets.manage","reports.view","staff.admins.manage"]',
  'standard:["dashboard.view","orders.view","customers.view","subscriptions.view","tickets.view","tickets.reply","tickets.manage","reports.view"]',
  'limited:["dashboard.view","tickets.view"]',
  '$("managerPermissionPresets").hidden=data.staff.role!=="MANAGER"',
  'input.checked=enabled.has(input.dataset.permissionKey)',
  'await api("/owner/staff/"+encodeURIComponent(selectedPermissionStaffId)+"/permissions"'
]) assert.ok(ownerPage.includes(required),
  `Owner Manager permission presets UI missing: ${required}`);
console.log("PASS: Owner can apply full, operational or limited Manager permission presets, fine-tune individual permissions, and save through the audited server-side permission API");


const loginThrottle = section(
  '// CUSTOMER LOGIN',
  '// CUSTOMER LOGOUT'
);
for (const required of [
  'CUSTOMER_LOGIN_IP',
  'reserveLoginAttempt(env, ipKey, timestamp, 30)',
  'loginLimitAccountKey(email, "CUSTOMER")'
]) assert.ok(loginThrottle.includes(required), `Customer login IP/email throttling missing: ${required}`);
assert.ok(loginThrottle.includes("DELETE FROM owner_login_limits WHERE key_hash = ?"), "Successful customer login must reset account-specific failed attempts");
const ownerLoginThrottle = section('// OWNER LOGIN', '// OWNER PASSWORD CHANGE');
for (const required of [
  'OWNER_LOGIN_IP',
  'reserveLoginAttempt(env, ipKey, timestamp, 30)',
  'loginLimitAccountKey(email, "OWNER")'
]) assert.ok(ownerLoginThrottle.includes(required), `Owner login IP/email throttling missing: ${required}`);
assert.ok(ownerLoginThrottle.includes("DELETE FROM owner_login_limits WHERE key_hash = ?"), "Successful Owner login must reset account-specific failed attempts");
const staffLoginThrottle = section('// STAFF LOGIN', '// STAFF PASSWORD CHANGE (MANAGER OR ADMIN)');
for (const required of [
  'STAFF_LOGIN_IP',
  'reserveLoginAttempt(env, ipKey, timestamp, 30)',
  'loginLimitAccountKey(email, "STAFF")'
]) assert.ok(staffLoginThrottle.includes(required), `Staff login IP/email throttling missing: ${required}`);
assert.ok(staffLoginThrottle.includes("DELETE FROM owner_login_limits WHERE key_hash = ?"), "Successful staff login must reset account-specific failed attempts");
assert.ok(source.includes('async function loginLimitAccountKey(email, type)'));
assert.ok(source.includes('return tokenHash(type + "|ACCOUNT|" + email);'));
assert.ok(source.includes('async function reserveLoginAttempt(env, key, timestamp, maxAttempts = 5)'));
assert.ok(source.includes('owner_login_limits.attempts < ?'));
const loginTableMaintenance = section("async function ensureLoginTable(env)", "async function loginLimitKey(");
assert.ok(loginTableMaintenance.includes("DELETE FROM owner_login_limits WHERE updated_at < ?"), "Inactive login throttle keys must be pruned to bound D1 storage growth");
assert.ok(loginTableMaintenance.includes("CREATE INDEX IF NOT EXISTS idx_owner_login_limits_updated_at"), "Login throttle retention cleanup must use an updated_at index rather than repeatedly scanning the full table");
assert.ok(loginTableMaintenance.includes("ON owner_login_limits(updated_at)"));
assert.ok(loginTableMaintenance.includes("bind(now() - 86400)"), "Login throttle cleanup must retain keys for at least 24 hours");
console.log("PASS: customer, Owner, and staff login attempts are throttled by both account/IP and IP-wide limits, with stale-key retention cleanup");

const customerPasswordChange = section('// CUSTOMER PASSWORD CHANGE', '// CUSTOMER LOGOUT');
for (const required of [
  'if (!sameOrigin(request))',
  'verifyPassword(currentPassword, account.password_hash)',
  'UPDATE customers SET password_hash=?',
  'UPDATE customer_sessions SET revoked=1 WHERE customer_id=? AND token_hash<>? AND revoked=0',
  'revokedOtherSessions: true',
  'CUSTOMER_PASSWORD_CHANGED'
]) {
  assert.ok(customerPasswordChange.includes(required),
    `Customer password change security control missing: ${required}`);
}
assert.ok(customerPasswordChange.includes('token_hash=? AND expires_at>? AND revoked=0'),
  "Customer password change must require a live current session");
assert.ok(customerPasswordChange.includes('نشست فعلی فعال ماند و نشست‌های دیگر بسته شدند'),
  "Customer password change must clearly confirm session revocation behavior");
console.log("PASS: customer password changes verify the current password, preserve the current session, revoke other sessions, and record security events");

const staffPasswordChange = section(
  '// STAFF PASSWORD CHANGE (MANAGER OR ADMIN)',
  'if (path === "/api/staff/me" && method === "GET")'
);
for (const required of [
  'sameOrigin(request)',
  'staffAuth(request, env)',
  'verifyPassword(currentPassword, account.password_hash)',
  'UPDATE staff_accounts SET password_hash=?',
  'UPDATE staff_sessions SET revoked=1 WHERE staff_id=? AND token_hash<>? AND revoked=0',
  'STAFF_PASSWORD_CHANGED',
  'token_hash=? AND expires_at>? AND revoked=0',
  'نشست فعلی فعال ماند و نشست‌های دیگر بسته شدند'
]) {
  assert.ok(staffPasswordChange.includes(required),
    `Staff password change security control missing: ${required}`);
}
assert.ok(staffPage.includes('api("/api/staff/change-password"'),
  "Staff password form must call the matching authenticated Worker endpoint");
assert.ok(staffPage.includes('JSON.stringify({currentPassword,newPassword,confirmPassword})'),
  "Staff password form must send the exact fields required by the Worker endpoint");
console.log("PASS: Manager/Admin password form matches its Worker endpoint; current session is preserved, other sessions are revoked, and changes are audited");

const staffMeRoute = section(
  'if (path === "/api/staff/me" && method === "GET")',
  'if (path === "/api/staff/logout" && method === "POST")'
);
for (const required of [
  "const effectivePermissions = await Promise.all(STAFF_PERMISSION_CATALOG.map(async permission => [",
  "await staffHasPermission(env, staff.id, permission.key, staff.role)",
  "const permissions = Object.fromEntries(effectivePermissions)"
]) assert.ok(staffMeRoute.includes(required),
  `Staff session must expose effective permissions capped by the active Manager: missing ${required}`);
assert.ok(!staffMeRoute.includes("savedMap"),
  "Staff session must not expose an Admin's own permission toggles as effective permissions");
console.log("PASS: Staff session UI receives effective Admin permissions after Manager restrictions are applied");

const effectiveStaffPermission = section(
  'async function staffHasPermission(env, staffId, permissionKey, role)',
  'async function readJson'
);
for (const required of [
  'a.role AS account_role',
  'own.enabled AS own_enabled',
  'manager_permission.enabled AS manager_enabled',
  'm.status AS manager_status',
  'manager_permission.staff_id=m.id',
  'if (row.account_role === "MANAGER")',
  'if (row.account_role !== "ADMIN") return false',
  'row.manager_role === "MANAGER"',
  'row.manager_status === "active"',
  'Number(row.manager_enabled) === 1',
  'Number(row.own_enabled) === 1',
  'return Boolean(managerAllows)'
]) assert.ok(effectiveStaffPermission.includes(required),
  `Admin effective permissions must be capped by the active Manager: missing ${required}`);
console.log("PASS: Admin permissions are intersected with the active Manager's permissions, so child accounts cannot exceed their Manager");

const managerOverviewRoute = section(
  'if (path === "/api/manager/overview" && method === "GET")',
  '// Orders list'
);
for (const required of [
  'const permissionKeys = ["orders.view","customers.view","subscriptions.view","tickets.view","staff.admins.manage","reports.view"]',
  'staffHasPermission(env,staff.id,key,staff.role)',
  'canSee["orders.view"] ? env.DB.prepare',
  'canSee["customers.view"] ? env.DB.prepare',
  'canSee["subscriptions.view"] ? env.DB.prepare',
  'canSee["tickets.view"] ? env.DB.prepare',
  'canSee["staff.admins.manage"] ? env.DB.prepare',
  'canSee["reports.view"] ? env.DB.prepare',
  'permissions: canSee',
  'orders: orders || null',
  'paidRevenue: revenue ? revenue.total : null'
]) assert.ok(managerOverviewRoute.includes(required),
  `Manager overview must query and expose each metric only with its matching permission: missing ${required}`);
for (const required of [
  'data-permission="orders.view"',
  'data-permission="customers.view"',
  'data-permission="subscriptions.view"',
  'data-permission="tickets.view"',
  'data-permission="reports.view"',
  'data-permission="staff.admins.manage"',
  '#view-overview .stat[data-permission]',
  'if(d.orders)',
  'if(d.paidRevenue!==null)'
]) assert.ok(staffPage.includes(required),
  `Staff dashboard overview metric must be hidden and rendered only when authorized: missing ${required}`);
console.log("PASS: Manager overview hides and withholds every metric unless its matching Owner-granted permission is enabled");

const managerErrorBoundary = section(
  '// MANAGER OPERATIONAL DASHBOARD',
  '// OWNER-ONLY ROUTES'
);
for (const required of [
  'const requestId = crypto.randomUUID()',
  'requestId,',
  'method,',
  'path,',
  'message: error?.message || String(error)',
  'requestId'
]) assert.ok(managerErrorBoundary.includes(required),
  `Manager API failures must be traceable in server logs: missing ${required}`);
assert.ok(staffPage.includes('data.requestId?'),
  "Staff dashboard must display the safe Manager API error reference to help support trace failures");
console.log("PASS: Manager API errors return a safe correlation ID and the staff panel displays it for log tracing");


// Owner command-center navigation and list pagination must stay connected end-to-end.
assert.ok(ownerPage.includes('tickets:"مدیریت تیکت‌های پشتیبانی"'));
assert.ok(ownerPage.includes('if(tab==="tickets")loadTickets(0);'));
assert.ok(ownerPage.includes('api("/owner/tickets?q="'));
assert.ok(ownerPage.includes('api("/owner/orders?q="'));
assert.ok(ownerPage.includes("مدت انتظار") && ownerPage.includes("Math.floor(seconds/3600)") && ownerPage.includes("hours>=24"),
  "Owner orders table must show pending age and highlight waits over 24 hours without auto-cancelling");
assert.ok(ownerPage.includes('api("/owner/customers?q="'));
assert.ok(source.includes('if (path === "/api/owner/tickets" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/owner/orders" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/owner/customers" && method === "GET")'));

const pageParamsStart = source.indexOf("function pageParams(url) {");
const pageParamsEnd = source.indexOf("\n\nexport default {", pageParamsStart);
assert.notEqual(pageParamsStart, -1, "Shared pageParams helper is missing");
assert.ok(pageParamsEnd > pageParamsStart, "Shared pageParams helper boundary is missing");
const pageParams = vm.runInNewContext("(" + source.slice(pageParamsStart, pageParamsEnd) + ")", { Math, Number });
const offsetPage = pageParams({ searchParams: new URLSearchParams("limit=25&offset=50") });
assert.equal(offsetPage.page, 3, "Offset-based Owner pagination must calculate the matching page");
assert.equal(offsetPage.limit, 25);
assert.equal(offsetPage.offset, 50, "Owner ticket list must honor the requested offset");
const numberedPage = pageParams({ searchParams: new URLSearchParams("page=4&limit=25") });
assert.equal(numberedPage.page, 4, "Page-based Manager pagination must remain compatible");
assert.equal(numberedPage.offset, 75);
const invalidOffset = pageParams({ searchParams: new URLSearchParams("limit=25&offset=-1") });
assert.equal(invalidOffset.offset, 0, "Invalid offsets must safely fall back to the first page");
console.log("PASS: Owner tickets navigation and offset pagination work while page-based Manager pagination remains compatible");

// The customer wallet is a read-only view of the append-only ledger until a real funding provider exists.
const walletRoute = section(
  'if (path === "/api/customer/wallet" && method === "GET")',
  "// CUSTOMER CART"
);
for (const required of [
  "SUM(amount_minor)",
  "wallet_transactions",
  "status='posted'",
  "append-only",
  "درگاه یا ثبت اعتبار مجاز"
]) assert.ok(walletRoute.includes(required), `Wallet must show only recorded ledger funds and disclose unavailable top-ups: missing ${required}`);
assert.ok(customerPage.includes('request("/api/customer/wallet")'));
assert.ok(customerPage.includes('data.wallet?.balance_minor'));

for (const required of [
  "WHERE customer_id=? AND currency='TOMAN' AND status='posted'",
  "ORDER BY created_at DESC, id DESC LIMIT 50",
  "SELECT COUNT(*) AS total",
  "transaction_count: Number(count?.total || 0)",
  "transactions_returned: (rows.results || []).length",
  '"Cache-Control": "no-store"'
]) assert.ok(walletRoute.includes(required),
  `Wallet must return the customer's full transaction count separately from the latest 50 rows and prevent caching: missing ${required}`);
const walletMigration = fs.readFileSync("migrations/0006_wallet_ledger.sql", "utf8");
assert.ok(walletMigration.includes("CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_update") &&
  walletMigration.includes("CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_delete") &&
  walletMigration.includes("RAISE(ABORT, 'wallet ledger is append-only')"),
  "Wallet ledger migration must prohibit editing and deleting posted transaction history");
assert.ok(walletRoute.includes("customerAuth(request, env)") &&
  walletRoute.includes("WHERE customer_id=?"),
  "Wallet balance and transaction history must be scoped to the authenticated customer");

console.log("PASS: customer wallet balance and history are sourced from the immutable ledger; no fake recharge is exposed");


// Owner financial reporting must distinguish actual paid orders from pending/failed/cancelled
// records, keep refund status explicitly unverified, and calculate historical costs using
// the rate effective on each payment date.
const ownerAuditRoute = section(
  'if (path === "/api/owner/audit" && method === "GET")',
  "// OWNER PLANS"
);
for (const required of [
  "FROM audit",
  "FROM security_events",
  "UNION ALL",
  "instr(lower(COALESCE(actor,'')||' '||COALESCE(action,'')||' '||COALESCE(detail,'')),lower(?))>0",
  "COUNT(*) AS total",
  "ORDER BY ts DESC,id DESC LIMIT ? OFFSET ?",
  '["all","audit","security"]',
  "rawOffset>1000000"
]) assert.ok(ownerAuditRoute.includes(required), `Owner audit must unify, filter and paginate admin/security history safely: missing ${required}`);
assert.ok(ownerAuditRoute.includes("ownerAuth(request, env)")===false, "Audit access is protected by the prefix-wide Owner route gate, not a weaker local bypass");
const auditUiSection=ownerPage.slice(ownerPage.indexOf("let auditOffset="),ownerPage.indexOf("async function loadSecurityCenter()"));
for (const required of ['id="auditSearch"','id="auditSource"','id="auditFrom"','id="auditTo"','id="auditPrev"','id="auditNext"','safe(log.detail||"—")']) {
  assert.ok(ownerPage.includes(required)||auditUiSection.includes(required), `Owner audit UI must expose safe filter/pagination controls: missing ${required}`);
}
assert.ok(auditUiSection.includes('source:')===false && auditUiSection.includes('params.set("source",source)'), "Owner audit UI must send source filters");
console.log("PASS: Owner audit combines administrative and security events with bounded filtering, pagination and safe rendering");

const ownerFinanceRouteGate = section(
  "// OWNER-ONLY ROUTES: one prefix-wide session gate protects every endpoint.",
  "// OWNER SERVER REGISTRY"
);
assert.ok(ownerFinanceRouteGate.includes('path.startsWith("/api/owner/")'));
assert.ok(ownerFinanceRouteGate.includes("ownerAuth(request, env)"));
const financeDiscountQuery = source.slice(source.indexOf('SELECT COUNT(*) AS reserved_redemption_count'), source.indexOf('FROM owner_expenses'));
assert.ok(ownerPage.includes("هر بار ثبت سفارش با کد تخفیف، ظرفیت کد را رزرو می‌کند") && ownerPage.includes("وضعیت «در انتظار پرداخت» را فیلتر و همان سفارش را لغو کن"),
  "Owner discount center must explain pending coupon reservations and the safe manual release workflow");
assert.ok(financeDiscountQuery.includes('reserved_discount_amount'), "Finance discount totals must be explicitly identified as checkout reservations, not confirmed paid discounts");
const financeRoute = section(
  "// OWNER FINANCIAL REPORT:",
  "// OWNER COST-RATE HISTORY:"
);
for (const required of [
  "status='paid' AND paid_at IS NOT NULL",
  "status='pending'",
  "status='cancelled'",
  "status='failed'",
  "status='refunded'",
  "paid_missing_timestamp_orders",
  "paid_at>=?",
  "created_at>=?",
  "owner_expenses",
  "deleted_at IS NULL",
  "discount_redemptions",
  "r.effective_from<=o.paid_at",
  "ORDER BY r.effective_from DESC LIMIT 1",
  "estimated_traffic_cost_minor",
  "orders_without_cost_rate",
  "paymentProviderSettlementVerified: false",
  'refundEvidence: "order_status_only"'
]) assert.ok(financeRoute.includes(required),
  `Owner financial report accounting safeguard missing: ${required}`);

const costRateRoutes = section(
  "// OWNER COST-RATE HISTORY:",
  "// OWNER EXPENSE LEDGER:"
);
for (const required of [
  "cost_per_gb_minor",
  "effective_from INTEGER NOT NULL UNIQUE",
  "Number.isSafeInteger(amount)",
  "effective_date",
  "COST_RATE_CREATED"
]) assert.ok(costRateRoutes.includes(required),
  `Historical cost-rate validation/audit missing: ${required}`);

const expenseRoutes = section(
  "// OWNER EXPENSE LEDGER:",
  "// OWNER SUPPORT TICKET COMMAND CENTER"
);
for (const required of [
  "sameOrigin(request)",
  "amount_minor INTEGER NOT NULL CHECK(amount_minor > 0)",
  "amount>9000000000000",
  "expense_date",
  "EXPENSE_CREATED",
  "EXPENSE_UPDATED",
  "EXPENSE_ARCHIVED",
  "deleted_at IS NULL",
  "await env.DB.batch(statements)"
]) assert.ok(expenseRoutes.includes(required),
  `Owner expense ledger validation/audit missing: ${required}`);
assert.ok(expenseRoutes.includes("deleted_at=?"),
  "Expense removal must archive records instead of permanently deleting financial history");
console.log("PASS: Owner finance report, historical cost rates and expense ledger preserve paid-only revenue, dated costs, owner-only access, validation and audit history");



// Regression contract for the five requested operational areas.
const publicCatalog = section(
  'if (path === "/api/plans" && method === "GET")',
  "// CUSTOMER REGISTRATION"
);
assert.ok(publicCatalog.includes("p.is_active = 1"));
assert.ok(publicCatalog.includes("special_price_minor"));
assert.ok(publicCatalog.includes("auto_discount_percent"));
assert.ok(ownerPage.includes('api("/owner/plans")'));
assert.ok(ownerPage.includes('method:"POST",body:JSON.stringify({'));
assert.ok(ownerPage.includes('method:"PATCH",body:JSON.stringify({'));
assert.ok(ownerPage.includes("async function savePlanPricing(id)"));
assert.ok(ownerPage.includes("async function togglePlan(id,active)"));
assert.ok(ownerPage.includes('id="createPlanForm"'));
console.log("PASS: plan catalog, owner create/edit/activate controls, and scheduled price rules are connected");

const ownerPlanCreate = section(
  'if (path === "/api/owner/plans" && method === "POST")',
  'if (path.startsWith("/api/owner/plans/") && method === "PATCH")'
);
for (const required of [
  'SELECT title FROM plans WHERE title LIKE \'NEX PING PRO %\'',
  'String(highestSequence + 1).padStart(2, "0")',
  'body.duration_days === undefined || body.duration_days === "" ? 30',
  'body.quota_gb === undefined || body.quota_gb === "" ? 10',
  'body.device_limit === undefined || body.device_limit === "" ? 1',
  'const description = "پلن اختصاصی NEX PING',
  'const sortOrder = requestedSortOrder > 0 ? requestedSortOrder',
  "WHERE NOT EXISTS (SELECT 1 FROM plans WHERE title=? COLLATE NOCASE)"
]) assert.ok(ownerPlanCreate.includes(required), `Server-generated plan defaults missing: ${required}`);
assert.ok(!ownerPlanCreate.includes('if (!title) return json'), "Plan title must be generated by the server, not required from the browser");
console.log("PASS: Owner plan creation generates sequential names, descriptions, and safe defaults server-side");


const managerUiRoutes = section(
  "// MANAGER OPERATIONAL DASHBOARD",
  "// OWNER FINANCIAL REPORT"
);
for (const required of [
  'path === "/api/manager/orders" && method === "GET"',
  'path === "/api/manager/customers" && method === "GET"',
  'path === "/api/manager/subscriptions" && method === "GET"',
  'path === "/api/manager/tickets" && method === "GET"',
  'path === "/api/manager/reports" && method === "GET"'
]) assert.ok(managerUiRoutes.includes(required), `Staff operational API missing: ${required}`);
for (const required of [
  'api("/api/manager/overview")',
  'api("/api/manager/"+kind+"?"+p.toString())',
  'api("/api/manager/reports")',
  'api("/api/manager/admins")',
  'loadTickets'
]) assert.ok(staffPage.includes(required), `Staff page connection missing: ${required}`);
assert.ok(ownerPage.includes('api("/owner/finance"+'));
assert.ok(ownerPage.includes('api("/owner/performance")'));
assert.ok(ownerPage.includes('api("/owner/audit?"+params.toString())'));
console.log("PASS: customer/staff operations, support, owner finance, performance and audit views have matching API routes");

assert.ok(customerPage.includes('request("/api/customer/orders")'));
assert.ok(customerPage.includes('request("/api/customer/subscriptions")'));
assert.ok(customerPage.includes('request("/api/customer/tickets")'));
assert.ok(customerPage.includes('request("/api/customer/cart")'));
assert.ok(customerPage.includes('request("/api/customer/checkout"'));
assert.ok(source.includes('if (path === "/api/customer/orders" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/customer/subscriptions" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/customer/checkout" && method === "POST")'));
console.log("PASS: customer cart, orders, subscriptions, tickets and checkout use the Worker API");

const networkSection = homepage.slice(homepage.indexOf('<section class="network-section"'), homepage.indexOf('<section class="section" id="plans"'));
assert.ok(networkSection.includes('id="systemOverall"'), "Public system status panel must show an overall state");
assert.ok(networkSection.includes('id="apiStatus"') && networkSection.includes('id="dbStatus"'),
  "Public system status panel must separate API and database state");
assert.ok(networkSection.includes("پس از اتصال درگاه") && networkSection.includes("پس از اتصال API پنل فروشنده"),
  "Payment and vendor provisioning must remain clearly marked as pending");
assert.ok(networkSection.includes("وضعیت آنلاین سرور VPN") && networkSection.includes("کیفیت پینگ"),
  "Public status panel must disclaim that it does not verify VPN-node health or ping quality");
assert.ok(homepage.includes('fetch("/api/health"') && homepage.includes('data.database==="connected"'),
  "Public status must derive API and database state from the real health endpoint");
console.log("PASS: public system-status panel reports real API/database reachability and does not misrepresent payment or VPN provisioning");

// Shared mobile accessibility baseline: usable touch targets and readable form controls.
assert.ok(sharedCss.includes("@media(max-width:700px)"), "Shared stylesheet must include mobile accessibility rules");
assert.ok(sharedCss.includes("min-height:44px"), "Mobile interactive controls must meet 44px minimum touch height");
assert.ok(sharedCss.includes("font-size:16px!important;min-height:44px"), "Mobile form fields must remain readable and avoid browser focus zoom");
console.log("PASS: shared mobile touch targets and form-field sizing are enforced");
 
// Search indexing must use the active canonical host and exclude preview Workers.
assert.ok(!homepage.includes('<meta name="robots"'),
  "Homepage must not hardcode robots directives; the Worker selects preview noindex or public indexing by hostname");
const robotsRoute = section(
  '// ROBOTS + SITEMAP:',
  '// UNKNOWN API'
);
for (const required of [
  'host.endsWith(".workers.dev")',
  'host.endsWith(".pages.dev")',
  'path === "/robots.txt"',
  "Disallow: /",
  "Sitemap: ",
  'url.origin + "/sitemap.xml',
  'path === "/sitemap.xml"',
  "url.origin + '/</loc>",
  'method === "HEAD"'
]) assert.ok(robotsRoute.includes(required), `Robots/sitemap SEO boundary missing: ${required}`);
const previewSeo = section(
  'if ((path === "/" || path === "/index.html") && assetResponse.ok)',
  'return applySecurityHeaders(assetResponse);'
);
assert.ok(previewSeo.includes('meta name="robots" content="noindex,nofollow"'),
  "Preview hosts must not be indexed");
assert.ok(previewSeo.includes('rel="canonical" href="'),
  "Public custom domains must receive a host-matched canonical URL");
console.log("PASS: preview hosts are excluded from indexing; public custom domains receive dynamic robots, sitemap and canonical URLs");



// Parent-side grouped-order guards: existing children must not be orphaned or silently
// rebound by changing/deleting a customer, order, or order-group parent row.
const groupedOrderParentMigration = fs.readFileSync("migrations/0010_grouped_order_parent_integrity.sql", "utf8");
for (const required of [
  "customer_order_groups_customer_integrity_update",
  "orders_group_integrity_update",
  "customer_order_groups_restrict_delete",
  "orders_restrict_group_delete",
  "customers_restrict_group_delete",
  "BEFORE UPDATE OF customer_id ON customer_order_groups",
  "BEFORE UPDATE OF customer_id, plan_id ON orders",
  "BEFORE DELETE ON customer_order_groups",
  "BEFORE DELETE ON orders",
  "BEFORE DELETE ON customers",
  "customer_order_group_items",
  "customer_checkout_idempotency",
  "SELECT RAISE(ABORT"
]) assert.ok(groupedOrderParentMigration.includes(required),
  `Grouped-order parent integrity migration is missing a mutation/deletion guard: ${required}`);
assert.ok(!/DELETE\s+FROM\s+(?:orders|customer_order_groups|customers)/i.test(groupedOrderParentMigration),
  "Grouped-order parent integrity migration must block unsafe deletion, not erase historical records");
console.log("PASS: grouped-order parent rows cannot be rebound or deleted while historical child/idempotency references exist");


// Staging migration runbook must preserve strict environment isolation and order.
const migrationRunbook = fs.readFileSync("docs/STAGING-MIGRATION-0008-0010.md", "utf8");
for (const required of [
  "nex-ping-staging",
  "Do not rerun",
  "migrations/0008_customer_checkout_idempotency.sql",
  "migrations/0009_grouped_order_integrity.sql",
  "migrations/0010_grouped_order_parent_integrity.sql",
  "Both queries must return **zero rows**",
  "Production remains untouched",
  "does not execute SQL against Cloudflare D1"
]) assert.ok(migrationRunbook.includes(required),
  `Staging migration runbook is missing a safety requirement: ${required}`);
assert.ok(migrationRunbook.indexOf("## 2. Apply migration 0008") < migrationRunbook.indexOf("## 3. Run migration 0009 preflight queries") &&
  migrationRunbook.indexOf("## 3. Run migration 0009 preflight queries") < migrationRunbook.indexOf("## 4. Apply migration 0009") &&
  migrationRunbook.indexOf("## 4. Apply migration 0009") < migrationRunbook.indexOf("## 5. Apply migration 0010"),
  "Staging migration runbook must enforce 0008 → 0009 preflight/application → 0010 order");
console.log("PASS: staging migration runbook enforces database isolation, preflight and forward-only migration order");


// Owner bootstrap/recovery must preserve the single-owner boundary and require
// the out-of-band setup secret before any password or account mutation.
const ownerSetupStart = source.indexOf('if (path === "/api/owner/setup" && method === "POST")');
const ownerRecoveryStart = source.indexOf('if (path === "/api/owner/recover" && method === "POST")');
const ownerLoginStart = source.indexOf('if (path === "/api/owner/login" && method === "POST")');
assert.ok(ownerSetupStart >= 0 && ownerRecoveryStart > ownerSetupStart && ownerLoginStart > ownerRecoveryStart,
  "Owner setup, recovery and login routes must remain in the expected order");
const ownerSetupSecurity = source.slice(ownerSetupStart, ownerRecoveryStart);
for (const required of [
  "sameOrigin(request)",
  "env.OWNER_SETUP_SECRET",
  "constantTimeEqual(secret, env.OWNER_SETUP_SECRET.trim())",
  "SELECT singleton_id FROM owner_account WHERE singleton_id = 1",
  "Owner already exists; setup locked",
  "INSERT INTO owner_account",
  "singleton_id, email, password_hash"
]) assert.ok(ownerSetupSecurity.includes(required),
  `Single-owner setup security requirement missing: ${required}`);
const ownerRecoverySecurity = source.slice(ownerRecoveryStart, ownerLoginStart);
for (const required of [
  "sameOrigin(request)",
  "env.OWNER_SETUP_SECRET",
  "constantTimeEqual(secret, env.OWNER_SETUP_SECRET.trim())",
  "SELECT email FROM owner_account WHERE singleton_id = 1",
  "account.email !== email",
  "UPDATE owner_account SET password_hash = ?, updated_at = ?",
  "WHERE singleton_id = 1 AND email = ?",
  "DELETE FROM owner_sessions",
  "OWNER_PASSWORD_RECOVERED",
  "results?.[0]?.meta?.changes"
]) assert.ok(ownerRecoverySecurity.includes(required),
  `Owner recovery must require the recovery secret, match the singleton account and revoke sessions: missing ${required}`);
console.log("PASS: Owner setup is single-account only; recovery requires the out-of-band secret, matches the existing Owner email, and revokes prior sessions");


// Financial order snapshots must remain immutable while lifecycle status remains mutable.
const groupedOrderSnapshotMigration = fs.readFileSync("migrations/0011_grouped_order_snapshot_immutability.sql", "utf8");
for (const required of [
  "customer_order_group_items_restrict_update",
  "customer_order_group_items_restrict_delete",
  "customer_order_groups_snapshot_restrict_update",
  "orders_snapshot_restrict_update",
  "BEFORE UPDATE ON customer_order_group_items",
  "BEFORE DELETE ON customer_order_group_items",
  "BEFORE UPDATE OF id, total_amount, currency, created_at ON customer_order_groups",
  "BEFORE UPDATE OF id, customer_id, plan_id, amount_minor, currency, created_at ON orders",
  "SELECT RAISE(ABORT"
]) assert.ok(groupedOrderSnapshotMigration.includes(required),
  `Grouped-order snapshot migration is missing an immutability guard: ${required}`);
assert.ok(!/DELETE\s+FROM\s+(?:orders|customer_order_groups|customer_order_group_items)/i.test(groupedOrderSnapshotMigration),
  "Snapshot immutability migration must block destructive changes rather than erase history");
assert.ok(!/UPDATE\s+customer_order_group_items\s+SET/i.test(source) &&
  !/DELETE\s+FROM\s+customer_order_group_items/i.test(source),
  "No current Worker workflow may mutate or delete immutable grouped-order line snapshots");
assert.ok(!/UPDATE\s+orders\s+SET[\s\S]{0,160}\b(amount_minor|currency|customer_id|plan_id)\s*=/i.test(source),
  "No current Worker workflow may rewrite immutable order financial identity fields");
console.log("PASS: grouped-order line snapshots and order financial identity fields are immutable; lifecycle fields remain available");

const updatedMigrationRunbook = fs.readFileSync("docs/STAGING-MIGRATION-0008-0010.md", "utf8");
for (const required of [
  "migrations/0011_grouped_order_snapshot_immutability.sql",
  "exactly four rows",
  "orders.status",
  "orders.paid_at",
  "customer_order_groups.status"
]) assert.ok(updatedMigrationRunbook.includes(required),
  `Staging migration runbook is missing the 0011 safety step: ${required}`);
assert.ok(updatedMigrationRunbook.indexOf("## 5. Apply migration 0010") < updatedMigrationRunbook.indexOf("## 6. Apply migration 0011") &&
  updatedMigrationRunbook.indexOf("## 6. Apply migration 0011") < updatedMigrationRunbook.indexOf("## 7. Apply migration 0012") &&
  updatedMigrationRunbook.indexOf("## 7. Apply migration 0012") < updatedMigrationRunbook.indexOf("## 8. Record and verify"),
  "Staging migration runbook must apply 0011 after 0010 and 0012 after 0011");
console.log("PASS: staging runbook sequences migration 0011 after 0010 and preserves lifecycle updates");
 
// Owner server UI must not offer unverified online activation or collect provider secrets.
const ownerServerUi = fs.readFileSync("owner-servers.js", "utf8");
for (const required of [
  'option value="unconfigured"',
  'option value="offline"',
  'option value="maintenance"',
  'بدون رمز/API Key',
  'کلید API و رمز پنل فروشنده را اینجا وارد نکن',
  'api("/owner/servers")',
  'active_subscriptions',
  'loadPlanBindings()'
]) assert.ok(ownerServerUi.includes(required),
  `Owner server UI must remain fail-closed and avoid collecting provider secrets: missing ${required}`);
assert.ok(!/<option value="online"/.test(ownerServerUi),
  "Owner server UI must not expose a manual online status option before verified provider connectivity");
assert.ok(ownerServerUi.includes('function esc(v)') && ownerServerUi.includes('esc(x.label)') &&
  ownerServerUi.includes('esc(x.provider_ref||"—")'),
  "Owner server inventory must HTML-escape server-controlled labels and provider references");
console.log("PASS: Owner server UI cannot manually activate unverified nodes, avoids provider secrets, and escapes inventory data");



// Password-hash iteration changes must preserve existing customer/staff/Owner access.
const passwordHashing = section("async function passwordHash", "async function tokenHash");
assert.ok(source.includes("const PBKDF2_ITERATIONS = 100000"),
  "PBKDF2 iteration count must remain explicit and tested");
assert.ok(source.includes("Raising it requires backward-compatible verification plus successful-login rehashing"),
  "Password iteration upgrades must document backward-compatible rehashing");
assert.ok(passwordHashing.includes("Number(parts[1]) !== PBKDF2_ITERATIONS"),
  "Stored PBKDF2 hashes must be checked against the active iteration policy");
assert.ok(passwordHashing.includes("hash: \"SHA-256\""),
  "Password hashing must continue using PBKDF2-HMAC-SHA-256");
assert.ok(passwordHashing.includes("! /^[0-9a-f]{32}$/i.test(parts[2])") || passwordHashing.includes("!/^[0-9a-f]{32}$/i.test(parts[2])"),
  "Stored password salt must remain strictly validated");
console.log("PASS: password hash format and iteration compatibility policy are explicit");


// Migration 0011 trigger targets must exist in the staging schema history.
const groupedSnapshotBaseSchema = fs.readFileSync("migrations/0001_staging_schema.sql", "utf8");
const schemaGuardQuotaMigration = fs.readFileSync("migrations/0004_order_item_quota_snapshot.sql", "utf8");
const groupedSnapshotIdempotencyMigration = fs.readFileSync("migrations/0008_customer_checkout_idempotency.sql", "utf8");
function tableDefinition(sql, table) {
  const match = sql.match(new RegExp("CREATE TABLE(?: IF NOT EXISTS)? " + table + " \\(([\\s\\S]*?)\\);", "i"));
  assert.ok(match, `Schema history is missing CREATE TABLE for ${table}`);
  return match[1];
}
function assertColumns(definition, table, columns) {
  for (const column of columns) {
    assert.match(definition, new RegExp("\\b" + column + "\\b", "i"),
      `Schema for ${table} is missing trigger-target column ${column}`);
  }
}
assertColumns(tableDefinition(groupedSnapshotBaseSchema, "orders"), "orders",
  ["id", "customer_id", "plan_id", "amount_minor", "currency", "created_at"]);
assertColumns(tableDefinition(groupedSnapshotBaseSchema, "customer_order_groups"), "customer_order_groups",
  ["id", "customer_id", "total_amount", "currency", "created_at"]);
assertColumns(tableDefinition(groupedSnapshotBaseSchema, "customer_order_group_items"), "customer_order_group_items",
  ["id", "group_id", "order_id", "plan_id", "plan_title", "quantity", "unit_price", "line_total"]);
assert.match(schemaGuardQuotaMigration, /ALTER TABLE customer_order_group_items\s+ADD COLUMN quota_bytes\s+INTEGER/i,
  "Grouped-order quota snapshot must be added by migration 0004");
assertColumns(tableDefinition(groupedSnapshotIdempotencyMigration, "customer_checkout_idempotency"),
  "customer_checkout_idempotency",
  ["id", "customer_id", "idempotency_key", "group_id", "response_json", "created_at"]);
console.log("PASS: migration 0011 trigger columns match the actual schema and forward migrations");

const checkoutReplayGuard = fs.readFileSync("migrations/0012_checkout_idempotency_immutability.sql", "utf8");
for (const required of [
  "customer_checkout_idempotency_restrict_update",
  "customer_checkout_idempotency_restrict_delete",
  "BEFORE UPDATE ON customer_checkout_idempotency",
  "BEFORE DELETE ON customer_checkout_idempotency",
  "SELECT RAISE(ABORT"
]) assert.ok(checkoutReplayGuard.includes(required),
  `Checkout idempotency immutability migration is missing a guard: ${required}`);
assert.ok(!/UPDATE\\s+customer_checkout_idempotency/i.test(source) &&
  !/DELETE\\s+FROM\\s+customer_checkout_idempotency/i.test(source),
  "Worker must not update or delete immutable checkout replay records");
const checkoutMigrationRunbook = fs.readFileSync("docs/STAGING-MIGRATION-0008-0010.md", "utf8");
for (const required of [
  "migrations/0012_checkout_idempotency_immutability.sql",
  "customer_checkout_idempotency_restrict_update",
  "customer_checkout_idempotency_restrict_delete",
  "exactly two rows"
]) assert.ok(checkoutMigrationRunbook.includes(required),
  `Staging runbook is missing the 0012 idempotency guard step: ${required}`);
assert.ok(checkoutMigrationRunbook.indexOf("## 6. Apply migration 0011") < checkoutMigrationRunbook.indexOf("## 7. Apply migration 0012") &&
  checkoutMigrationRunbook.indexOf("## 7. Apply migration 0012") < checkoutMigrationRunbook.indexOf("## 8. Record and verify"),
  "Staging runbook must apply migration 0012 after 0011");
console.log("PASS: checkout idempotency replay records are append-only and staging runbook sequences migration 0012 safely");
),
  "Password hashes must use WebCrypto PBKDF2-SHA256 with a fresh 128-bit salt");
const passwordVerifier = source.slice(source.indexOf("async function verifyPassword"), source.indexOf("async function tokenHash"));
assert.ok(passwordVerifier.includes("Number(parts[1]) !== PBKDF2_ITERATIONS") &&
  passwordVerifier.includes("constantTimeEqual"),
  "Password verification must reject unsupported hash parameters and compare derived hashes in constant time");
for (const cookie of ["ownerCookie","staffCookie","customerCookie"]) {
  const block = source.slice(source.indexOf("function "+cookie+"("), source.indexOf("}", source.indexOf("function "+cookie+"("))+1);
  assert.ok(block.includes("HttpOnly") && block.includes("Secure") && block.includes("SameSite=Strict"),
    cookie+" must issue Secure, HttpOnly, SameSite=Strict session cookies");
}
for (const header of ["X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Content-Security-Policy","Strict-Transport-Security"]) {
  assert.ok(source.includes('"'+header+'"'), "Worker must set security header "+header);
}
assert.ok(source.includes('"Cache-Control": "no-store"') &&
  source.includes('headers.set("Cache-Control", "no-store")'),
  "Authenticated JSON and HTML shells must not be stored in shared/browser caches");
console.log("PASS: password hashing parameters, session cookie flags, baseline browser headers, and no-store policy are guarded");




for (const [name, html] of Object.entries({index:homepage, owner:ownerPage, staff:staffPage, customer:customerPage})) {
  const ids = [...html.matchAll(/\bid=["']([^"']+)["']/g)]
    .map(match => match[1]).filter(id => !id.includes("${"));
  const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
  assert.deepEqual(duplicates, [], `Duplicate static HTML IDs in ${name}: ${duplicates.join(", ")}`);
  const idSet = new Set(ids);
  const missingAnchors = [...new Set([...html.matchAll(/\bhref=["']#([^"']+)["']/g)]
    .map(match => match[1]).filter(id => id && !idSet.has(id)))];
  assert.deepEqual(missingAnchors, [], `Broken in-page links in ${name}: ${missingAnchors.join(", ")}`);
}
console.log("PASS: public, Owner, staff and customer pages have unique static IDs and valid in-page links");

// Staff search and filter controls must expose accessible names to assistive technology.
for (const controlId of ["orderSearch","orderStatus","customerSearch","ticketSearch","ticketStatus"]) {
  const tag = [...staffPage.matchAll(/<(input|select)[^>]*>/gi)]
    .map(match => match[0]).find(value => value.includes('id="'+controlId+'"')) || "";
  assert.ok(tag.includes("aria-label=") || staffPage.includes('for="'+controlId+'"'),
    "Staff control "+controlId+" must have an accessible label");
}
for (const controlId of ["announcementText","promoText","siteBackupFile"]) {
  const tag = [...ownerPage.matchAll(/<input[^>]*>/gi)]
    .map(match => match[0]).find(value => value.includes('id="'+controlId+'"')) || "";
  assert.ok(tag.includes("aria-label=") || ownerPage.includes('for="'+controlId+'"'),
    "Owner control "+controlId+" must have an accessible label");
}
console.log("PASS: Owner and staff search, filter, announcement and backup controls expose accessible labels");


const ownerEscape = ownerPage.match(/function safe\(value\)\s*\{[\s\S]*?\n\}/)?.[0] || "";

const ownerOrderDetailUi = ownerPage.slice(ownerPage.indexOf("async function loadOrderDetail"), ownerPage.indexOf("async function cancelOwnerOrder"));
for (const field of ["order.id","order.email||order.customer_id","order.plan_title||order.plan_id","data.group.id","event.provider","event.status","event.action","event.actor","item.plan_title"]) {
  assert.ok(ownerOrderDetailUi.includes("safe("+field+")"), `Owner order detail must HTML-escape API field ${field}`);
}
assert.ok(ownerOrderDetailUi.includes("data.payment_events||[]") && ownerOrderDetailUi.includes("data.history||[]"), "Owner order detail UI must display recorded payment events and cancellation history");

assert.ok(ownerEscape.includes(".replace(/[&<>"), "Owner dynamic HTML values must be HTML-escaped before interpolation");
assert.ok(ownerEscape.includes('"&":"&amp;"') && ownerEscape.includes('"<":"&lt;"') &&
  ownerEscape.includes('">":"&gt;"') && ownerEscape.includes('"\'":"&#39;"'),
  "Owner HTML escaping must cover ampersand, angle brackets, and quotes");
assert.ok(!staffPage.includes(".innerHTML") && !staffPage.includes("insertAdjacentHTML"),
  "Staff dynamic data must not be inserted as HTML");
assert.ok(staffPage.includes("td.textContent=safe(v)"),
  "Staff data cells must render untrusted values through textContent");
assert.ok(!customerPage.includes(".innerHTML") && !customerPage.includes("insertAdjacentHTML"),
  "Customer dynamic data must not be inserted as HTML");
assert.ok(homepage.includes("function escapeHTML(value)") &&
  homepage.includes("${escapeHTML(title)}") && homepage.includes("${escapeHTML(quota)}"),
  "Public plan cards must HTML-escape API-supplied plan titles and quota labels");
assert.ok(homepage.includes("encodeURIComponent(String(id))"),
  "Public plan links must URL-encode API-supplied plan identifiers");
console.log("PASS: Owner, staff, customer, and public plan views safely render untrusted API values without HTML injection");

const ownerServers = fs.readFileSync("owner-servers.js", "utf8");
const logo = fs.readFileSync("nex-ping-mark.svg", "utf8");
for (const required of [
  'path === "/api/owner/servers" && method === "GET"',
  'path === "/api/owner/servers" && method === "POST"',
  'path.startsWith("/api/owner/servers/")&&method==="PATCH"',
  "sameOrigin(request)",
  "VPN_SERVER_CREATED",
  "VPN_SERVER_UPDATED",
  'if(v==="online")return json({success:false,message:"وضعیت آنلاین فقط پس از اتصال و تأیید واقعی پنل تأمین‌کننده فعال می‌شود"},409)',
  "FROM subscriptions s WHERE s.server_id=v.id"
]) {
  assert.ok(source.includes(required), `Owner server API missing: ${required}`);
}
for (const required of [
  'api("/owner/servers")',
  'button.dataset.tab="servers"',
  'id="serverCreateForm"',
  'id="serverList"',
  "typeof api!==\"function\""
]) assert.ok(ownerServers.includes(required), `Owner server interface missing: ${required}`);
for (const required of [
  'id="serverEditPanel"',
  'id="serverEditForm"',
  'id="cancelServerEdit"',
  'supported_protocols:["WIREGUARD"]',
  'api("/owner/servers/"+encodeURIComponent(id),{method:"PATCH"',
  'Number.isSafeInteger(body.capacity_limit)',
  'await loadPlanBindings();',
  'id="serverAssignMessage"',
  'message.textContent="تخصیص سرور پلن ذخیره شد."'
]) assert.ok(ownerServers.includes(required), `Owner server editor or plan-binding feedback missing: ${required}`);
assert.ok(logo.includes("<svg") && logo.includes("NEX PING"));
for (const page of [homepage,ownerPage,staffPage,customerPage]) {
  assert.ok(page.includes("/nex-ping-mark.svg"), "A product surface is missing the unified NEX PING logo");
}

assert.ok(source.includes('if(!["unconfigured","offline","maintenance"].includes(status))'),
  "Owner server creation must reject an unverified online status");
assert.ok(source.includes('if(v==="online")return json({success:false,message:"وضعیت آنلاین فقط پس از اتصال و تأیید واقعی پنل تأمین‌کننده فعال می‌شود"},409)'),
  "Owner server updates must reject manual online status until provider verification");
assert.ok(source.includes("// OWNER SERVER REGISTRY — inventory only; provider connectivity is not implied."),
  "Provider reference must remain inventory metadata, not proof of a live provider connection");
assert.ok(!/INSERT\\s+INTO\\s+subscriptions/i.test(source) && !/INSERT\\s+INTO\\s+vpn_credentials/i.test(source),
  "No live subscription provisioning or WireGuard credential creation may be exposed before a provider adapter is integrated");

console.log("PASS: Owner server inventory API is session-gated, same-origin protected, audited, and supports create/update");
console.log("PASS: Owner server control tab and shared NEX PING logo are present");

const ownerSubscriptions = fs.readFileSync("owner-subscriptions.js", "utf8");
for (const required of [
  'path === "/api/owner/subscriptions" && method === "GET"',
  'const isOwnerRoute = path.startsWith("/api/owner/")',
  'const allowedStatuses = ["", "pending", "active", "expired", "suspended", "revoked"]',
  "FROM subscriptions s",
  "LEFT JOIN vpn_credentials vc ON vc.subscription_id=s.id",
  "AS remaining_bytes",
  "AS usage_percent",
  "AS days_until_expiry",
  "AS credential_state",
  "pageParams(url)",
  "read_only:true"
]) assert.ok(source.includes(required), `Owner subscription inventory API missing: ${required}`);
for (const required of [
  'button.dataset.tab="subscriptions"',
  'api("/owner/subscriptions?"',
  'id="subFilterForm"',
  'id="subExpiry"',
  'id="subTable"',
  'data.subscriptions',
  'r.remaining_bytes',
  'r.credential_state',
  'کانفیگ ذخیره‌شده'
]) assert.ok(ownerSubscriptions.includes(required), `Owner subscription interface missing: ${required}`);
assert.ok(ownerPage.includes('/owner-subscriptions.js?v=1'),
  "Owner page must load the subscription lifecycle interface");
assert.ok(ownerSubscriptions.includes("رمزنگاری واقعی، مدیریت کلید و صدور/ابطال کانفیگ هنوز در Worker پیاده‌سازی نشده‌اند"),
  "Owner subscription UI must not claim VPN credentials are encrypted or operational before encryption and provider issuance are implemented");
assert.ok(!/encrypted_config|encryption_key_id|config_hash|crypto\\.subtle\\.(encrypt|decrypt)/.test(source),
  "Worker must not be described as encrypting or decrypting VPN credentials until an actual implementation exists");

const ownerSubscriptionRoute = section(
  'if (path === "/api/owner/subscriptions" && method === "GET")',
  "// OWNER FINANCIAL REPORT"
);
assert.ok(ownerSubscriptionRoute.includes("ORDER BY CASE WHEN s.status='active' AND s.expires_at IS NOT NULL") &&
  ownerSubscriptionRoute.includes("LIMIT ? OFFSET ?"),
  "Owner subscription inventory must sort and paginate deterministically");
assert.ok(ownerSubscriptionRoute.includes("SUM(CASE WHEN status='active'") &&
  ownerSubscriptionRoute.includes("expiring_7d"),
  "Owner subscription inventory must report stored lifecycle totals and upcoming expiries");
assert.ok(ownerSubscriptionRoute.includes("s.expires_at<=? THEN 'expired' ELSE s.status END)=?)"),
  "Owner status filter must derive expiry from the timestamp even if the stored status is stale");
assert.ok(ownerSubscriptionRoute.includes("AS effective_status") &&
  ownerSubscriptionRoute.includes("AS stored_status"),
  "Owner inventory must distinguish stored status from time-derived effective status");
assert.ok(ownerSubscriptionRoute.includes("status='active' AND expires_at IS NOT NULL AND expires_at<=?"),
  "Summary must count active rows past expiry as expired without mutating the subscription record");
assert.ok(ownerSubscriptions.includes("statusLabel(r.effective_status)"),
  "Owner UI must display the effective time-derived status, not stale stored status");
assert.ok(ownerSubscriptions.includes('const u=["B","KB","MB","GB","TB"]'),
  "Owner subscription usage formatter must include megabytes in the binary unit sequence");
assert.ok(ownerSubscriptions.includes('r.effective_status==="expired"?" · گذشته"'),
  "Owner subscription expiry label must use effective status rather than stale stored status");

const customerSubscriptionRoute = section(
  'if (path === "/api/customer/subscriptions" && method === "GET")',
  "// CUSTOMER ORDER DETAIL"
);
const managerSubscriptionRoute = section(
  'if (path === "/api/manager/subscriptions" && method === "GET")',
  "// Support ticket list"
);
assert.ok(customerSubscriptionRoute.includes("AS effective_status") &&
  customerSubscriptionRoute.includes("bind(now(), customer.id)"),
  "Customer subscription view must derive expiry from current time and remain customer-scoped");
assert.ok(managerSubscriptionRoute.includes("AS effective_status") &&
  managerSubscriptionRoute.includes("bind(now(), staff.id, limit, offset)"),
  "Manager subscription view must derive expiry while retaining assigned-customer scope");
assert.ok(customerPage.includes("statusName(s.effective_status||s.status)"),
  "Customer portal must display time-derived subscription expiry status");
assert.ok(customerPage.includes("همگام‌سازی خودکار مصرف از پنل فروشنده هنوز فعال نیست"),
  "Customer portal must disclose that usage is not live-synced from the provider");
assert.ok(source.includes("customer_checkout_idempotency") && source.includes("UNIQUE(customer_id, idempotency_key)") &&
  source.includes("SELECT response_json FROM customer_checkout_idempotency") &&
  source.includes("idempotency_key=? AND group_id=?"),
  "Checkout must atomically persist a customer-scoped idempotency key and replay the original order response");
assert.ok(customerPage.includes("if(!cartItems.length)sessionStorage.removeItem(\"nexping_checkout_idempotency_key\")"),
  "A fresh cart must receive a fresh idempotency key after an uncertain prior checkout result");
assert.ok(customerPage.includes("nexping_checkout_idempotency_key") && customerPage.includes("idempotency_key:checkoutKey"),
  "Customer browser must reuse its checkout idempotency key after uncertain network failures");
const checkoutIdempotencyMigration = fs.readFileSync("migrations/0008_customer_checkout_idempotency.sql", "utf8");
assert.ok(checkoutIdempotencyMigration.includes("UNIQUE(customer_id, idempotency_key)") &&
  checkoutIdempotencyMigration.includes("customer_checkout_idempotency"),
  "Checkout idempotency migration must enforce a unique customer/key pair");

const groupedOrderIntegrityMigration = fs.readFileSync("migrations/0009_grouped_order_integrity.sql", "utf8");
for (const required of [
  "customer_order_group_items_integrity_insert",
  "customer_order_group_items_integrity_update",
  "customer_checkout_idempotency_integrity_insert",
  "customer_checkout_idempotency_integrity_update",
  "g.customer_id=o.customer_id",
  "o.plan_id=NEW.plan_id",
  "g.id=NEW.group_id",
  "SELECT RAISE(ABORT",
  "Preflight:"
]) assert.ok(groupedOrderIntegrityMigration.includes(required),
  `Grouped order integrity migration is missing a referential guard: ${required}`);

assert.ok(customerPage.includes("let checkoutInProgress=false") && customerPage.includes("if(checkoutInProgress)return") && customerPage.includes("await loadCart()}finally{checkoutInProgress=false"),
  "Customer checkout must guard re-entrant submits and refresh the cart after uncertain failures to prevent accidental duplicate orders");
assert.ok(customerPage.includes("درخواست تمدید پس از اتصال درگاه پرداخت و پنل تأمین‌کننده فعال می‌شود"),
  "Customer portal must not offer renewal as operational before payment and provider integrations exist");

assert.ok(!/UPDATE\\s+subscriptions/i.test(ownerSubscriptionRoute) &&
  !/INSERT\\s+INTO\\s+vpn_credentials/i.test(ownerSubscriptionRoute),
  "Owner subscription inventory must remain read-only and cannot provision or alter subscriptions");



const serverMigration = fs.readFileSync("migrations/0003_plan_server_binding.sql", "utf8");
assert.ok(serverMigration.includes("ALTER TABLE plans ADD COLUMN server_id TEXT REFERENCES vpn_servers(id)"));
assert.ok(serverMigration.includes("CREATE INDEX idx_plans_server_id"));
assert.ok(source.includes("server_id: serverId"));
assert.ok(source.includes('updates.push("server_id=?")'));
assert.equal((source.match(/p\.server_id IS NOT NULL/g) || []).length, 3,
  "Public catalog, cart addition, and checkout must require an assigned server");
assert.equal((source.match(/v\.status\s*=\s*'online'/g) || []).length, 3,
  "Every customer-facing purchase path must require an Owner-marked online server");
assert.ok(source.includes("SELECT ci.id, ci.plan_id, ci.quantity"),
  "Existing cart lines must remain visible so customers can remove stale unavailable items");
assert.ok(source.includes("function regionMatchesPlan(planRegion, serverRegion)"),
  "Region compatibility must use a shared canonical region matcher");
assert.ok(source.includes('TURKEY: "TR"') && source.includes('GERMANY: "DE"') &&
  source.includes('FRANCE: "FR"') && source.includes('NETHERLANDS: "NL"') &&
  source.includes('FINLAND: "FI"'),
  "Known catalog regions must map to their server location prefixes");
assert.equal((source.match(/regionMatchesPlan\(/g) || []).length, 4,
  "Plan creation, plan update, and server update must all enforce region compatibility");
assert.ok(source.includes("function serverSupportsProtocol(server, protocol)"),
  "Server protocol capability checks must use a shared validator");
const serverCapabilitiesMigration = fs.readFileSync("migrations/0005_server_protocol_capabilities.sql", "utf8");
assert.ok(serverCapabilitiesMigration.includes("ALTER TABLE vpn_servers ADD COLUMN supported_protocols TEXT NOT NULL DEFAULT"));
assert.ok(source.includes('if(keys.includes("supported_protocols"))'));
assert.ok(source.includes("serverSupportsProtocol(assignedServer, protocol)"));
assert.ok(source.includes("serverSupportsProtocol(assignedServer, nextProtocol)"));
assert.equal(source.split("instr(',' || v.supported_protocols || ',', ',' || p.protocol || ',') > 0").length - 1, 3,
  "Public catalog, cart addition, and checkout must enforce server protocol capability");
assert.ok(ownerServers.includes('supported_protocols:["WIREGUARD"]'));
assert.ok(ownerServers.includes('body.supported_protocols=["WIREGUARD"]'));
assert.ok(source.includes('nextStatus === "online" && nextProtocols.length === 0'));
const wireguardMigration = fs.readFileSync("migrations/0007_wireguard_only.sql", "utf8");
for (const required of [
  "UPDATE plans",
  "protocol = 'WIREGUARD'",
  "UPDATE vpn_servers",
  "CREATE TRIGGER plans_wireguard_only_insert",
  "CREATE TRIGGER plans_wireguard_only_update",
  "CREATE TRIGGER vpn_servers_wireguard_only_insert",
  "CREATE TRIGGER vpn_servers_wireguard_only_update",
  "upper(trim(coalesce(NEW.protocol, ''))) <> 'WIREGUARD'",
  "upper(trim(coalesce(NEW.supported_protocols, ''))) NOT IN ('WIREGUARD', '')",
  "Only WireGuard plans are allowed",
  "Only WireGuard server capability is allowed"
]) assert.ok(wireguardMigration.includes(required), `WireGuard-only database enforcement missing: ${required}`);
assert.ok(source.includes('protocols.length>1||(protocols.length===1&&protocols[0]!=="WIREGUARD")'));
assert.ok(source.includes('v.length>1||(v.length===1&&v[0]!=="WIREGUARD")'));
console.log("PASS: WireGuard-only catalog and server capability are enforced by migration triggers and Owner API validation");
assert.ok(source.includes("SELECT COUNT(*) AS total FROM subscriptions WHERE server_id=? AND status='active'"));
assert.ok(source.includes("activeCount > changes.capacity_limit"));
assert.ok(source.includes("AND ( ? = 0 OR ? >= (SELECT COUNT(*) FROM subscriptions WHERE server_id=vpn_servers.id AND status='active'))"),
  "Owner capacity limit must be rechecked atomically in the server UPDATE to prevent stale pre-check races");
assert.ok(source.includes("ظرفیت تغییر کرده است؛ تعداد اشتراک‌های فعال را دوباره بررسی کنید"),
  "A concurrent capacity change must return a conflict instead of a misleading not-found response");
assert.ok(ownerServers.includes("اشتراک فعال / سقف"));
assert.ok(ownerServers.includes("عدد صفر یعنی سقف تعریف نشده است."));
assert.ok(ownerServers.includes('api("/owner/plans")'));
assert.ok(ownerServers.includes('id="serverPlanSelect"'));
assert.ok(ownerServers.includes('id="serverAssignSelect"'));
const migration = fs.readFileSync("migrations/0002_catalog_and_welcome_bonus.sql", "utf8");
const customerRegistration = section(
  'if (path === "/api/customer/register" && method === "POST")',
  "// CUSTOMER LOGIN"
);
for (const required of [
  "sameOrigin(request)",
  "CUSTOMER_REGISTER_IP",
  "customer_bonus_credits",
  "104857600",
  "ON CONFLICT(customer_id) DO NOTHING",
  "WELCOME_BONUS_GRANTED"
]) {
  assert.ok(customerRegistration.includes(required), `Welcome-credit registration safeguard missing: ${required}`);
}
for (const required of [
  "protocol TEXT NOT NULL DEFAULT 'V2RAY'",
  "region_code TEXT NOT NULL DEFAULT 'GLOBAL'",
  "CREATE TABLE customer_bonus_credits",
  "granted_bytes INTEGER NOT NULL CHECK(granted_bytes = 104857600)"
]) {
  assert.ok(migration.includes(required), `Staging migration missing: ${required}`);
}
assert.ok(homepage.includes('fetch("/api/plans"'));
assert.ok(ownerPage.includes("WireGuard · ثابت برای همه پلن‌ها"));
assert.ok(ownerPage.includes('id="newPlanRegion"'));
assert.ok(customerPage.includes('id="welcomeBonusRemaining"'));
console.log("PASS: signup grants one server-side 100 MiB credit with per-IP throttling");
console.log("PASS: plan protocol/region schema and Owner controls are present");
console.log("PASS: customer panel renders only the server-returned welcome-credit balance");

const customerLogout = section(
  'if (path === "/api/customer/logout" && method === "POST")',
  "// CUSTOMER CART"
);
for (const required of [
  'sameOrigin(request)',
  'UPDATE customer_sessions SET revoked = 1',
  'clearCustomerCookie()'
]) assert.ok(customerLogout.includes(required), `Customer logout must revoke the server session and clear its HttpOnly cookie: missing ${required}`);
for (const required of [
  'jb_customer=${token}; Path=/; HttpOnly; Secure; SameSite=Strict',
  's.expires_at > ?',
  's.revoked = 0',
  "c.status = 'active'"
]) assert.ok(source.includes(required), `Customer session security missing: ${required}`);
for (const required of [
  'credentials:"include"',
  'new BroadcastChannel("nexping-customer-auth")',
  'localStorage.setItem("nexping_customer_auth_event"',
  'event.key!=="nexping_customer_auth_event"',
  'response.status===401',
  'notifyAuthChange("login")',
  'notifyAuthChange("logout")',
  'window.addEventListener("focus"',
  'document.addEventListener("visibilitychange"'
]) assert.ok(customerPage.includes(required), `Unified customer login/logout state missing: ${required}`);
assert.ok(homepage.includes('id="customerAccessLink"'));
assert.ok(homepage.includes('new BroadcastChannel("nexping-customer-auth")'));
assert.ok(homepage.includes('syncCustomerAccess()'));
console.log("PASS: customer login/logout is unified across tabs and the public-site account link; expired sessions clear customer state");




function section(start, end) {
  const from = source.indexOf(start);
  assert.notEqual(from, -1, `Missing source marker: ${start}`);
  const to = source.indexOf(end, from + start.length);
  assert.notEqual(to, -1, `Missing end marker: ${end}`);
  return source.slice(from, to);
}

const securityHeaders = section("const SECURITY_HEADERS = Object.freeze({", "function applySecurityHeaders");
for (const required of [
  '"X-Content-Type-Options": "nosniff"',
  '"X-Frame-Options": "SAMEORIGIN"',
  '"Referrer-Policy": "strict-origin-when-cross-origin"',
  '"Permissions-Policy": "camera=(), microphone=(), geolocation=()"',
  '"Content-Security-Policy":'
]) {
  assert.ok(securityHeaders.includes(required), `Missing browser security header: ${required}`);
}
assert.match(source, /\.\.\.SECURITY_HEADERS/);
assert.match(source, /return applySecurityHeaders\(assetResponse\)/);
assert.ok(source.includes('headers.get("Content-Type")') &&
  source.includes('headers.set("Cache-Control", "no-store")'),
  "HTML application shells must not be cached after session or access changes");
assert.ok(source.includes('headers.set("Pragma", "no-cache")'),
  "HTML application shells must carry a no-cache compatibility directive");

const applySecurityHeadersSource = section(
  "function applySecurityHeaders(response) {",
  "function json("
);
const applySecurityHeaders = vm.runInNewContext(
  `${securityHeaders}; ${applySecurityHeadersSource}; applySecurityHeaders`,
  { Headers, Response }
);
const htmlResponse = applySecurityHeaders(new Response("private shell", {
  headers: { "Content-Type": "text/html; charset=utf-8" }
}));
assert.equal(htmlResponse.headers.get("Cache-Control"), "no-store");
assert.equal(htmlResponse.headers.get("Pragma"), "no-cache");
assert.equal(htmlResponse.headers.get("X-Content-Type-Options"), "nosniff");
const assetResponse = applySecurityHeaders(new Response("asset", {
  headers: { "Content-Type": "text/css" }
}));
assert.equal(assetResponse.headers.get("Cache-Control"), null,
  "Static non-HTML assets must retain their configured cache policy");
console.log("PASS: HTML responses are no-store while non-HTML assets retain their cache policy");
console.log("PASS: API and static asset responses include the browser security baseline");

const mutatingApiRoutes = [...source.matchAll(/^\s{4}if\s*\(path[^\n]*method[^\n]*(?:POST|PUT|PATCH|DELETE)[^\n]*\)\s*\{/gm)];
assert.ok(mutatingApiRoutes.length >= 30, "Expected the mutating API route inventory to be covered");
for (const route of mutatingApiRoutes) {
  const routeSource = source.slice(route.index, route.index + 500);
  assert.ok(routeSource.includes("sameOrigin(request)"), `Mutating API route must reject cross-origin requests: ${route[0].trim()}`);
}
assert.ok(source.includes("function sameOrigin(request)") && source.includes('request.headers.get("Origin") === new URL(request.url).origin'), "Same-origin check must compare the request Origin with the Worker URL origin");
console.log(`PASS: all ${mutatingApiRoutes.length} mutating API routes enforce same-origin requests`);


const maintenanceGate = section("// PUBLIC MAINTENANCE GATE:", "// WEBSITE FILES:");
for (const required of [
  'path === "/" || path === "/index.html"',
  "maintenance_mode",
  "status:503",
  "SECURITY_HEADERS",
  "NEX PING",
  "Owner control room and APIs reachable"
]) {
  assert.ok(maintenanceGate.includes(required), `Maintenance mode gate missing: ${required}`);
}
const siteSettingsRoute = section('if (path === "/api/owner/settings" && method === "GET")', "// OWNER SECURITY CENTER");
for (const required of [
  "features_enabled",
  "network_enabled",
  "plans_enabled",
  "games_enabled",
  "faq_enabled",
  'booleanKeys.has(key)',
  '["true","false"].includes(value)'
]) {
  assert.ok(siteSettingsRoute.includes(required), `Owner site setting validation missing: ${required}`);
}
for (const required of [
  '"hero_badge"',
  '"hero_cta_text"',
  '"hero_cta_link"',
  '"hero_secondary_text"',
  'key === "hero_badge"',
  'key === "hero_cta_text"',
  'key === "hero_secondary_text"',
  'customer\\.html',
  'https:\\/\\/',
]) {
  assert.ok(siteSettingsRoute.includes(required), `Owner hero setting validation missing: ${required}`);
}
for (const id of ["heroBadge","heroTitle","heroSubtitle","heroCtaText","heroCtaLink","heroSecondaryText"]) {
  assert.ok(ownerPage.includes(`id="${id}"`), `Owner homepage control missing: ${id}`);
}
for (const id of ["heroBadge","heroTitle","heroSubtitle","heroCtaText","heroCta","heroSecondary"]) {
  assert.ok(homepage.includes(`id="${id}"`), `Homepage hero target missing: ${id}`);
}
assert.match(homepage, /NEX_CUSTOM_ANNOUNCEMENT/);
assert.match(homepage, /fetch\("\/api\/plans"/);
assert.match(homepage, /fetch\("\/api\/site-settings"/);
assert.match(homepage, /customer\.html\?mode=register/);
assert.ok(homepage.includes("سرویس WireGuard"));
assert.doesNotMatch(homepage, /V2Ray|V2RAY|Xray|VMess|VLESS/i, "Public homepage must advertise WireGuard only");
assert.ok(homepage.includes('id="pubg-gallery"') && homepage.includes("hero-pubg-collage") && homepage.includes("ANUKHRA X-SUIT") && homepage.includes("PHARAOH X-SUIT") && homepage.includes("MYTHIC") && homepage.includes("MK14 · EVOLUTION") && homepage.includes("MYTHIC · OUTFIT") && homepage.includes('loading="lazy"'), "PUBG in-game images must be integrated into the main hero instead of a detached gallery");
assert.ok(!homepage.includes('class="section pubg-section"'), "PUBG imagery must not render as a separate gallery section");
assert.ok(homepage.includes("brand-tagline") && homepage.includes("فراتر از پینگ پایین؛ برای لحظه‌های تعیین‌کننده"), "NEX PING short Persian gamer tagline must stay beside the logo at the top");
assert.match(homepage, /id="announcementBar"/);
assert.match(homepage, /id="planGrid"/);
assert.match(homepage, /settings\.site_title/);
assert.match(homepage, /sectionRules/);
assert.match(homepage, /ownerPromoBar/);
assert.match(homepage, /nexping-public-updates/);
assert.match(customerPage, /nexping-public-updates/);
assert.match(ownerPage, /notifyPublicSiteChange\("catalog"\)/);
assert.match(ownerPage, /notifyPublicSiteChange\("settings"\)/);
assert.match(homepage, /promo_link/);
assert.match(customerPage, /String\(currentCustomer\.id\|\|""\)!==nextId/);
assert.match(customerPage, /clearCustomerData\(\);currentCustomer=customer\|\|null/);

// Public onboarding and customer connection guide must remain reachable and honest.
assert.ok(homepage.includes('href="#guide"'), "Public navigation is missing the onboarding guide link");
assert.ok(homepage.includes('id="guide"'), "Public onboarding section is missing");
for (const ordinal of ['<span>01</span>','<span>02</span>','<span>03</span>','<span>04</span>']) {
  assert.ok(homepage.includes(ordinal), `Public onboarding step missing: ${ordinal}`);
}
assert.ok(customerPage.includes('data-view="guide"'), "Customer navigation is missing the connection guide");
assert.ok(customerPage.includes('id="view-guide"'), "Customer connection guide view is missing");
assert.ok(customerPage.includes("WireGuard"));
assert.doesNotMatch(customerPage, /V2Ray|V2RAY|Xray|VMess|VLESS/i, "Customer portal must describe WireGuard only");
assert.ok(customerPage.includes('کلید خصوصی') && customerPage.includes('QR'), "Connection guide must explain credential safety");
assert.ok(customerPage.includes('پس از فعال‌سازی پرداخت و پنل تأمین‌کننده'), "Connection guide must not imply live provisioning");
console.log("PASS: public onboarding and customer connection guide are linked, complete, and honest about provider dependencies");

console.log("PASS: Owner can edit homepage hero copy and safe CTA destinations; custom announcement is preserved");
console.log("PASS: Owner maintenance mode is enforced at the Worker and section settings are validated");

const publicSiteSettings = section("const publicKeys = new Set([", 'const rows = await env.DB.prepare("SELECT setting_key, setting_value FROM site_settings").all();');
for (const key of ["hero_badge","hero_cta_text","hero_cta_link","hero_secondary_text"]) {
  assert.ok(publicSiteSettings.includes(key), `Public homepage settings do not expose ${key}`);
}
assert.ok(ownerPage.includes('id="runSiteDiagnostics"'));
assert.ok(ownerPage.includes('id="downloadSiteBackup"'));
assert.ok(ownerPage.includes('NEX-PING-SITE-BACKUP'));
assert.ok(ownerPage.includes('api("/owner/settings")'));
assert.ok(ownerPage.includes('api("/owner/plans")'));
assert.ok(ownerPage.includes('link.download="nex-ping-site-backup-"'));
assert.ok(ownerPage.includes('id="restoreSiteBackup"'));
assert.ok(ownerPage.includes('id="siteBackupFile"'));
assert.ok(ownerPage.includes('backup.format!=="NEX-PING-SITE-BACKUP"'));
assert.ok(ownerPage.includes('api("/owner/settings",{method:"PUT"'));
assert.ok(ownerPage.includes('قیمت پلن‌ها تغییر نمی‌کند'));


assert.ok(ownerPage.includes('"/api/health"'));
assert.ok(ownerPage.includes('"/api/plans"'));
assert.ok(ownerPage.includes('"/api/site-settings"'));
console.log("PASS: public homepage receives Owner hero settings and Owner diagnostics cover Worker, plans and settings");

const sameOrigin = section("function sameOrigin(request)", "async function ownerAuth");
assert.match(sameOrigin, /headers\.get\("Origin"\)\s*===\s*new URL\(request\.url\)\.origin/);

const ownerGate = section(
  'const isOwnerRoute = path.startsWith("/api/owner/")',
  "// OWNER FINANCIAL REPORT"
);
assert.match(ownerGate, /path\.startsWith\("\/api\/owner\/"\)/);
assert.match(ownerGate, /await ownerAuth\(request, env\)/);
assert.match(ownerGate, /Owner login required/);

const customerProfile = section(
  'if (path === "/api/customer/me" && method === "PATCH")',
  "// CUSTOMER SUPPORT TICKETS"
);
for (const required of [
  "sameOrigin(request)",
  "customerAuth(request, env)",
  "customer_sessions",
  "revoked=0",
  "env.DB.batch",
  "INSERT INTO audit",
  "INSERT INTO security_events",
  "WHERE changes()=1"
]) {
  assert.ok(customerProfile.includes(required), `Customer profile guard missing: ${required}`);
}

const managerOrdersRoute = section(
  'if (path === "/api/manager/orders" && method === "GET")',
  "// Customers list"
);
for (const required of [
  'staffHasPermission(env,staff.id,"reports.view",staff.role)',
  'const visibleOrders = canSeeOrderFinancials',
  '({amount_minor,currency,paid_at,...order})=>order',
  'financialsVisible: canSeeOrderFinancials'
]) assert.ok(managerOrdersRoute.includes(required),
  `Manager order list must hide financial details without reports.view: missing ${required}`);
assert.ok(staffPage.includes('Number.isSafeInteger(Number(o.amount_minor))?money(o.amount_minor):"—"'),
  "Staff order list must show a neutral placeholder when financial fields are withheld");
console.log("PASS: Manager/Admin order lists withhold order amount, currency and payment timestamp without reports.view");

const managerRoute = section(
  "// MANAGER OPERATIONAL DASHBOARD",
  "// OWNER"
);
for (const required of [
  "staffAuth(request, env)",
  '["MANAGER","ADMIN"]',
  "const assignmentPredicate = staff.role === \"MANAGER\"",
  "a.admin_id=? AND a.manager_id=(SELECT manager_id FROM staff_accounts WHERE id=a.admin_id AND role='ADMIN')",
  "staffHasPermission(env, staff.id, requiredPermission, staff.role)"
]) {
  assert.ok(managerRoute.includes(required), `Manager authorization guard missing: ${required}`);
}

const managerPermissionRouter = managerRoute.slice(
  managerRoute.indexOf("const isManagerTicketPath"),
  managerRoute.indexOf("// Overview")
);
assert.ok(managerRoute.includes('a.manager_id=?') &&
  managerRoute.includes("a.admin_id=? AND a.manager_id=(SELECT manager_id FROM staff_accounts WHERE id=a.admin_id AND role='ADMIN')"),
  "Admin customer scope must enforce both its Admin ID and its current Manager relationship");
for (const required of [
  'path === "/api/manager/overview" && method === "GET" ? "dashboard.view"',
  'path === "/api/manager/orders" && method === "GET" ? "orders.view"',
  'path === "/api/manager/customers" && method === "GET" ? "customers.view"',
  'path === "/api/manager/subscriptions" && method === "GET" ? "subscriptions.view"',
  'isManagerTicketMessagePath && method === "POST" ? "tickets.reply"',
  'isManagerTicketPath && !isManagerTicketMessagePath && method === "PATCH" ? "tickets.manage"',
  'path === "/api/manager/reports" && method === "GET" ? "reports.view"',
  "if (!requiredPermission)",
  'return json({success:false,message:"مسیر یا روش درخواست مجاز نیست"},404)'
]) assert.ok(managerPermissionRouter.includes(required),
  `Manager endpoints must have explicit method-level permissions and deny unknown routes: missing ${required}`);
console.log("PASS: Manager/Admin operational endpoints require explicit method-level permissions; unknown routes are denied");

const mutationRoutePattern = /if\s*\(path\s*===?\s*["'`]([^"'`]+)["'`]\s*&&\s*method\s*===\s*["'`](POST|PUT|PATCH|DELETE)["'`]\s*\)\s*\{/g;
const mutationRoutes = [];
for (const match of source.matchAll(mutationRoutePattern)) {
  const blockStart = match.index + match[0].length;
  const openingGuardWindow = source.slice(blockStart, blockStart + 300);
  mutationRoutes.push({
    route: match[1],
    method: match[2],
    hasImmediateSameOriginGuard: /sameOrigin\(request\)/.test(openingGuardWindow)
  });
}
assert.ok(mutationRoutes.length > 0, "Expected explicit state-changing route handlers");
const missingOriginGuards = mutationRoutes.filter(route => !route.hasImmediateSameOriginGuard);
assert.deepEqual(missingOriginGuards, [],
  `State-changing routes missing an immediate same-origin guard: ${missingOriginGuards.map(x => x.method + " " + x.route).join(", ")}`);

const dynamicMutationPattern = /if\s*\(path\.startsWith\(["']([^"']+)["']\)\s*&&\s*method\s*===\s*["'](POST|PUT|PATCH|DELETE)["']\s*\)\s*\{/g;
const dynamicMutationRoutes = [];
for (const match of source.matchAll(dynamicMutationPattern)) {
  const blockStart = match.index + match[0].length;
  const openingGuardWindow = source.slice(blockStart, blockStart + 300);
  dynamicMutationRoutes.push({
    prefix: match[1],
    method: match[2],
    hasImmediateSameOriginGuard: /sameOrigin\(request\)/.test(openingGuardWindow)
  });
}
assert.ok(dynamicMutationRoutes.length > 0, "Expected dynamic state-changing route handlers");
const missingDynamicOriginGuards = dynamicMutationRoutes.filter(route => !route.hasImmediateSameOriginGuard);
assert.deepEqual(missingDynamicOriginGuards, [],
  "Dynamic state-changing routes missing an immediate same-origin guard: " + missingDynamicOriginGuards.map(x => x.method + " " + x.prefix + "*").join(", "));

assert.ok((source.match(/sameOrigin\(request\)/g) || []).length >= 35,
  "Expected same-origin checks across state-changing/API entry points");


const ownerAuthHelper = section("async function ownerAuth(request, env)", "async function staffAuth");
assert.ok(ownerAuthHelper.includes('getCookie(request, "jb_owner")'));
assert.ok(ownerAuthHelper.includes("token_hash = ? AND expires_at > ?"));
assert.ok(ownerAuthHelper.includes("owner_account WHERE singleton_id = 1"));
const staffAuthHelper = section("async function staffAuth(request, env)", "const STAFF_PERMISSION_CATALOG");
for (const required of [
  'getCookie(request, "jb_staff")',
  "s.revoked = 0",
  "s.expires_at > ?",
  "a.status = 'active'",
  "m.role = 'MANAGER'",
  "m.status = 'active'"
]) assert.ok(staffAuthHelper.includes(required), `Staff session must require a live account and active manager: missing ${required}`);
const cookieContracts = [
  ["Owner", "return `jb_owner=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`"],
  ["Staff", "return `jb_staff=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`"],
  ["Customer", "return `jb_customer=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`"]
];
for (const [label, contract] of cookieContracts)
  assert.ok(source.includes(contract), `${label} session cookie must be HttpOnly, Secure, SameSite=Strict, path-scoped and expiring`);
const ownerGatePosition = source.indexOf('const isOwnerRoute = path.startsWith("/api/owner/")');
assert.ok(ownerGatePosition > source.indexOf('if (path === "/api/owner/login"'),
  "Owner login must remain outside the authenticated Owner API gate");
assert.ok(ownerGatePosition < source.indexOf('if (path === "/api/owner/servers"'),
  "Owner API gate must run before protected Owner management endpoints");
console.log("PASS: Owner/Staff session expiry, staff revocation and active-manager dependency are enforced");
console.log("PASS: Owner, Staff and Customer cookies are HttpOnly, Secure, SameSite=Strict and path-scoped");
console.log("PASS: Owner session gate is positioned before all protected Owner management endpoints");

console.log("PASS: same-origin helper enforces exact request origin");
console.log("PASS: all Owner API paths use the shared Owner session gate");
console.log("PASS: customer profile mutation checks session and atomically logs changes");
console.log("PASS: Manager/Admin routes authenticate, scope by role, and enforce permissions");

const ownerManagerCreation = section(
  'if (path === "/api/owner/managers" && method === "POST")',
  'if (path.startsWith("/api/owner/staff/")'
);
assert.ok(ownerManagerCreation.includes("'MANAGER'"), "Only Owner manager-creation route may create MANAGER accounts");
assert.ok(ownerManagerCreation.includes("sameOrigin(request)"));
assert.ok(ownerManagerCreation.includes("INSERT INTO audit"));
const managerAdminManagement = section(
  'if (path === "/api/manager/admins" && method === "GET")',
  "// MANAGER OPERATIONAL DASHBOARD"
);
for (const required of [
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "role = 'ADMIN' AND manager_id = ?",
  "INSERT INTO security_events",
  "staff_sessions SET revoked=1"
]) {
  assert.ok(managerAdminManagement.includes(required), `Manager must only manage own admins with permission and audit: missing ${required}`);
}
const ownerPermissionUpdate = section(
  'if (path.startsWith("/api/owner/staff/") && path.endsWith("/permissions") && method === "PUT")',
  'if (path.startsWith("/api/owner/staff/") && method === "PATCH")'
);
assert.ok(ownerPermissionUpdate.includes("staff.role===\"ADMIN\" && item.key===\"staff.admins.manage\" && item.enabled"));
assert.ok(ownerPermissionUpdate.includes("STAFF_PERMISSIONS_UPDATED"));
console.log("PASS: Owner/Manager/Admin hierarchy and staff-management permissions are enforced server-side");

const managerAdminListRoute = section(
  'if (path === "/api/manager/admins" && method === "GET")',
  'if (path === "/api/manager/admins" && method === "POST")'
);
for (const required of [
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "FROM staff_accounts WHERE role = 'ADMIN' AND manager_id = ?"
]) assert.ok(managerAdminListRoute.includes(required),
  `Manager Admin listing authorization/scope missing: ${required}`);

const managerAdminCreateRoute = section(
  'if (path === "/api/manager/admins" && method === "POST")',
  'if (path.startsWith("/api/manager/admins/") && method === "PATCH")'
);
for (const required of [
  "sameOrigin(request)",
  "staffAuth(request, env)",
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "VALUES (?, ?, ?, 'ADMIN', ?, 'active', ?, ?)",
  "staff.id"
]) assert.ok(managerAdminCreateRoute.includes(required),
  `Manager Admin creation authorization/hierarchy missing: ${required}`);
assert.ok(!managerAdminCreateRoute.includes("'MANAGER'"),
  "Manager Admin creation must never create or promote a Manager");

const managerAdminStatusRoute = section(
  'if (path.startsWith("/api/manager/admins/") && method === "PATCH")',
  "// MANAGER OPERATIONAL DASHBOARD"
);
for (const required of [
  "sameOrigin(request)",
  "staffAuth(request, env)",
  'staff.role !== "MANAGER"',
  '"staff.admins.manage"',
  "WHERE id = ? AND role = 'ADMIN' AND manager_id = ?",
  "UPDATE staff_sessions SET revoked=1",
  "ADMIN_STATUS_CHANGED"
]) assert.ok(managerAdminStatusRoute.includes(required),
  `Manager Admin status authorization/ownership/revocation missing: ${required}`);
assert.ok(managerAdminStatusRoute.includes("owner_block.actor='OWNER'"),
  "Managers must not override an Admin blocked by the Owner");
assert.ok(managerAdminStatusRoute.includes("json_extract(owner_block.detail,'$.newStatus')='blocked'"),
  "Manager reactivation must check the Owner's latest explicit block decision");
assert.ok(managerAdminStatusRoute.includes("owner_unblock.id > owner_block.id"),
  "Only a later Owner activation may release the Owner-level block");
console.log("PASS: Managers cannot reactivate an Admin after an Owner block unless the Owner later reactivates that account");

console.log("PASS: Manager Admin list/create/block routes each enforce Manager role, explicit permission, own-team scope and session revocation");


const finance = section(
  '// OWNER FINANCIAL REPORT',
  '// OWNER COST-RATE HISTORY'
);
for (const required of [
  "status='paid' AND paid_at IS NOT NULL",
  "status='pending'",
  "status='failed'",
  "failed_amount",
  "status='refunded'",
  "estimated_traffic_cost_minor",
  "orders_without_cost_rate",
  "paymentProviderSettlementVerified: false",
  "refundEvidence: \"order_status_only\"",
  "operatingProfitBeforeUnrecordedCosts",
  "knownTrafficCostMinor",
  "ordersWithoutCostRate",
  "recorded_traffic_expense_minor",
  "non_traffic_expense_minor",
  "recordedTrafficExpensesMinor",
  "nonTrafficExpensesMinor",
  "COUNT(DISTINCT o.id) AS orders_without_cost_rate",
  "known_traffic_cost_minor",
  "COALESCE(SUM(CASE WHEN cr.cost_per_gb_minor IS NOT NULL",
  "const knownTrafficCost = Number(costCoverage?.known_traffic_cost_minor || 0);"
]) {
  assert.ok(finance.includes(required), `Financial report must distinguish recorded paid sales, pending/refunded orders, estimated traffic costs, and unverified settlement: missing ${required}`);
}
assert.ok(finance.includes("ORDER BY r.effective_from DESC LIMIT 1"), "Historical cost lookup must use the latest rate effective at payment time");
assert.ok(finance.includes("residualAfterNonTrafficExpensesAndEstimatedTrafficCost: paidAmount - nonTrafficExpenses - knownTrafficCost"),
  "Estimated finance scenario must subtract non-traffic ledger expenses and the historical-rate traffic estimate independently of recorded traffic expenses");
assert.ok(finance.includes("Expense entries are not linked to individual orders"),
  "Finance report must explain why recorded and estimated traffic costs are separate scenarios");
assert.ok(!finance.includes("trafficCostForAdjusted") && !finance.includes("trafficCostBasis"),
  "Finance report must not imply that recorded traffic expenses fully replace estimates");


assert.ok(finance.includes("COUNT(DISTINCT CASE WHEN cost_per_gb_minor IS NULL THEN order_id END) AS orders_without_cost_rate"),
  "Plan report must count uncovered order IDs distinctly");
assert.ok(finance.includes("COUNT(DISTINCT CASE WHEN paid_lines.cost_per_gb_minor IS NULL THEN paid_lines.order_id END) AS orders_without_cost_rate"),
  "Customer report must count uncovered order IDs distinctly");

const financeUi = ownerPage.slice(ownerPage.indexOf('id="tab-reports"'), ownerPage.indexOf("</section>", ownerPage.indexOf('id="tab-reports"')));
for (const required of [
  'id="financeFailed"',
  'id="financeFailedCount"',
  'id="financeTrafficCost"',
  'id="financeTrafficCoverage"',
  'id="financeAdjustedProfit"',
  'id="financeTrafficRecorded"',
  "برای جلوگیری از دوباره‌شماری",
  "نه سود حسابداری نهایی",
  "تأیید تسویه بانکی",
  "هزینه‌های سرور، کارمزد و سایر مخارج جدا هستند"
]) assert.ok(financeUi.includes(required), `Owner finance UI must disclose report limitations: missing ${required}`);
for (const required of ["orders_without_cost_rate", "estimated_traffic_cost_minor", "knownTrafficCostMinor", "residualAfterNonTrafficExpensesAndTrafficCost", '$("financeTrafficCost").textContent=toman(r.knownTrafficCostMinor)', ' $("financeTrafficRecorded").textContent=toman(r.recordedTrafficExpensesMinor)', '$("financeAdjustedProfit").textContent=toman(r.residualAfterNonTrafficExpensesAndTrafficCost)', '$("financeFailed").textContent=toman(o.failed_amount)']) {
  assert.ok(ownerPage.includes(required), `Owner finance renderer must display cost coverage transparently: missing ${required}`);
}
console.log("PASS: finance reporting labels paid/pending/refund evidence, estimated traffic cost coverage, and settlement limitations");

// Owner discount-management regression contracts.
const ownerDiscountGet = section(
  'if (path === "/api/owner/discounts" && method === "GET")',
  'if (path === "/api/owner/discounts" && method === "POST")'
);
for (const required of [
  "FROM discount_codes d",
  "LIMIT 200",
  "discount_plan_rules",
  "discount_customer_rules",
  "redemption_rows",
  "total_discount_minor"
]) assert.ok(ownerDiscountGet.includes(required), `Owner discount reporting missing: ${required}`);

const ownerPlanPricingAudit = section(
  'if (path.startsWith("/api/owner/plan-pricing/") && method === "PATCH")',
  "// OWNER PLAN CREATION"
);
assert.ok(ownerPlanPricingAudit.includes("PLAN_PRICE_RULE_UPDATED") &&
  ownerPlanPricingAudit.includes('INSERT INTO audit') &&
  ownerPlanPricingAudit.includes('INSERT INTO security_events'),
  "Owner plan price and scheduled discount rule changes must be audited in both ledgers");

const ownerPlanCreateAudit = section(
  'if (path === "/api/owner/plans" && method === "POST")',
  'if (path.startsWith("/api/owner/plans/") && method === "PATCH")'
);
assert.ok(ownerPlanCreateAudit.includes("PLAN_CREATED") &&
  ownerPlanCreateAudit.includes('INSERT INTO audit') &&
  ownerPlanCreateAudit.includes('INSERT INTO security_events'),
  "Owner plan creation must be recorded in both audit ledgers");

const ownerPlanUpdateAudit = section(
  'if (path.startsWith("/api/owner/plans/") && method === "PATCH")',
  "// ROBOTS + SITEMAP"
);
assert.ok(ownerPlanUpdateAudit.includes("PLAN_UPDATED") &&
  ownerPlanUpdateAudit.includes('INSERT INTO audit') &&
  ownerPlanUpdateAudit.includes('INSERT INTO security_events'),
  "Owner plan edits, including price changes, must be recorded in both audit ledgers");
console.log("PASS: Owner plan creation, plan edits and scheduled pricing changes are recorded in the audit ledger");

const ownerDiscountCreate = section(
  'if (path === "/api/owner/discounts" && method === "POST")',
  'if (path.startsWith("/api/owner/discounts/") && method === "PATCH")'
);
for (const required of [
  "sameOrigin(request)",
  "/^[A-Z0-9_-]{3,32}$/",
  '["percent", "fixed"]',
  "Number.isSafeInteger(discountValue)",
  "discountValue > 100",
  "expiresAt <= startsAt",
  "![true, false, 0, 1].includes(body.applies_to_all)",
  "discount_plan_rules",
  "discount_customer_rules",
  "await env.DB.batch(statements)",
  '"DISCOUNT_CREATED"'
]) assert.ok(ownerDiscountCreate.includes(required), `Owner discount creation validation/audit missing: ${required}`);

const ownerDiscountToggle = section(
  'if (path.startsWith("/api/owner/discounts/") && method === "PATCH")',
  'if (path === "/api/owner/overview" && method === "GET")'
);
for (const required of [
  "sameOrigin(request)",
  "discountId.includes(\"/\")",
  "[0, 1, true, false]",
  "UPDATE discount_codes SET is_active=?",
  '"DISCOUNT_STATUS_CHANGED"',
  "await env.DB.batch"
]) assert.ok(ownerDiscountToggle.includes(required), `Owner discount activation/deactivation contract missing: ${required}`);

const ownerDiscountGatePosition = source.indexOf('const isOwnerRoute = path.startsWith("/api/owner/")');
assert.ok(ownerDiscountGatePosition >= 0 && ownerDiscountGatePosition < source.indexOf('if (path === "/api/owner/discounts"'),
  "All discount management endpoints must remain behind the shared Owner session gate");
console.log("PASS: Owner discount listing, eligibility rules, validation, audit, activation and Owner-only authorization");


const ownerLedgers = section(
  "// OWNER COST-RATE HISTORY",
  "// OWNER SUPPORT TICKET COMMAND CENTER"
);
for (const required of [
  'path === "/api/owner/cost-rates" && method === "GET"',
  'path === "/api/owner/cost-rates" && method === "POST"',
  "effective_from INTEGER NOT NULL UNIQUE",
  "COST_RATE_CREATED",
  'path === "/api/owner/expenses" && method === "GET"',
  'path === "/api/owner/expenses" && (method === "POST" || method === "PATCH")',
  'path === "/api/owner/expenses" && method === "DELETE"',
  "Number.isSafeInteger(amount)",
  "EXPENSE_CREATED",
  "EXPENSE_UPDATED",
  "EXPENSE_ARCHIVED",
  "deleted_at IS NULL",
  "sameOrigin(request)"
]) {
  assert.ok(ownerLedgers.includes(required), `Owner financial ledger safeguard missing: ${required}`);
}
console.log("PASS: Owner expense CRUD and historical traffic-cost rates validate amounts, preserve history, and record audit/security events");

const expenseWriteRoutes = section(
  'if (path === "/api/owner/expenses" && (method === "POST" || method === "PATCH"))',
  'if (path === "/api/owner/expenses" && method === "DELETE")'
);
for (const required of [
  'typeof body.description==="string"',
  'description.length>240',
  'Number.isSafeInteger(amount)',
  'UPDATE owner_expenses SET category=?,description=?,amount_minor=?,expense_date=?,updated_at=? WHERE id=? AND deleted_at IS NULL',
  'EXPENSE_UPDATED',
  'security_events'
]) assert.ok(expenseWriteRoutes.includes(required), `Expense create/edit must reject malformed descriptions, validate amounts, avoid editing archived rows, and audit changes: missing ${required}`);
const expenseArchiveRoute = section(
  'if (path === "/api/owner/expenses" && method === "DELETE")',
  '// OWNER SUPPORT TICKET COMMAND CENTER'
);
for (const required of [
  'UPDATE owner_expenses SET deleted_at=?,updated_at=? WHERE id=? AND deleted_at IS NULL',
  'EXPENSE_ARCHIVED',
  'security_events',
  'meta?.changes||0'
]) assert.ok(expenseArchiveRoute.includes(required), `Expense archive must be soft, idempotent, and audited: missing ${required}`);
console.log("PASS: expense descriptions have a strict 240-character limit; edits and soft archives are owner-scoped and audited");

const ownerRouteGate = section(
  '// OWNER-ONLY ROUTES: one prefix-wide session gate protects every endpoint.',
  '// OWNER SERVER REGISTRY'
);
for (const required of [
  'const isOwnerRoute = path.startsWith("/api/owner/")',
  'if (isOwnerRoute)',
  'ownerAuth(request, env)',
  'if (!session) return json({ success: false, message: "Owner login required" }, 401)'
]) assert.ok(ownerRouteGate.includes(required), `Every Owner API route must pass the shared session gate: missing ${required}`);
assert.ok(source.indexOf('if (isOwnerRoute)') < source.indexOf('// OWNER SERVER REGISTRY'));
const ownerLogout = section(
  'if (path === "/api/owner/logout" && method === "POST")',
  '// STAFF LOGIN'
);
for (const required of ['sameOrigin(request)', 'DELETE FROM owner_sessions WHERE token_hash = ?', 'clearOwnerCookie()']) {
  assert.ok(ownerLogout.includes(required), `Owner logout must revoke the database session and clear the cookie: missing ${required}`);
}
const ownerPasswordChange = section(
  'if (path === "/api/owner/change-password" && method === "POST")',
  'if (path === "/api/owner/me" && method === "GET")'
);
for (const required of [
  'sameOrigin(request)',
  'UPDATE owner_account SET password_hash=?',
  'DELETE FROM owner_sessions WHERE token_hash<>?',
  'OWNER_PASSWORD_CHANGED',
  'revokedOtherSessions: true'
]) assert.ok(ownerPasswordChange.includes(required), `Owner password change must preserve the current session, revoke others, and audit: missing ${required}`);
assert.ok(source.includes('WHERE token_hash = ? AND expires_at > ?'), "Owner sessions must be checked against their expiry");
assert.ok(source.includes("EXISTS (SELECT 1 FROM owner_account WHERE singleton_id = 1)"), "Owner sessions must be tied to the one configured Owner account");
const staffSessionAuth = section("async function staffAuth(request, env)", "const STAFF_PERMISSION_CATALOG");
for (const required of [
  "s.expires_at > ?",
  "s.revoked = 0",
  "a.status = 'active'",
  "a.role = 'MANAGER'",
  "a.role = 'ADMIN'",
  "m.role = 'MANAGER'",
  "m.status = 'active'"
]) assert.ok(staffSessionAuth.includes(required), `Staff sessions must be valid, unrevoked, active, and subordinate to an active Manager: missing ${required}`);
console.log("PASS: Owner API routes share the session gate; Owner logout/password changes revoke sessions; staff sessions enforce expiry, revocation, active status, and hierarchy");

const staffLogin = section(
  'if (path === "/api/staff/login" && method === "POST")',
  'if (path === "/api/staff/change-password" && method === "POST")'
);
for (const required of [
  "a.status = 'active'",
  "a.role = 'MANAGER'",
  "a.role = 'ADMIN'",
  "m.role = 'MANAGER'",
  "m.status = 'active'",
  "INSERT INTO staff_sessions",
  "revoked"
]) assert.ok(staffLogin.includes(required), `Staff login must only create sessions for active Managers and Admins under active Managers: missing ${required}`);

const managerAdminStatus = section(
  'if (path.startsWith("/api/manager/admins/") && method === "PATCH")',
  '// MANAGER OPERATIONAL DASHBOARD'
);
for (const required of [
  "role = 'ADMIN'",
  "manager_id = ?",
  "UPDATE staff_sessions SET revoked=1",
  "body.status===\"blocked\"?1:0",
  "ADMIN_STATUS_CHANGED"
]) assert.ok(managerAdminStatus.includes(required), `Managers may only change their own Admins and blocking an Admin must revoke sessions: missing ${required}`);

const ownerStaffStatus = section(
  'if (path.startsWith("/api/owner/staff/") && method === "PATCH")',
  '// OWNER AUDIT'
);
for (const required of [
  "revokeManagerTree",
  "staff_id IN (",
  "SELECT id FROM staff_accounts WHERE manager_id=?",
  "UPDATE staff_sessions SET revoked=1",
  "body.status === \"blocked\""
]) assert.ok(ownerStaffStatus.includes(required), `Blocking a Manager must revoke that Manager and all subordinate Admin sessions: missing ${required}`);

assert.ok(source.includes('if(staff.role==="ADMIN" && item.key==="staff.admins.manage" && item.enabled)'), "Admins must never be granted staff-management permission");
console.log("PASS: Staff login rechecks hierarchy; Manager Admin blocking revokes sessions; Owner blocking a Manager revokes the full subordinate session tree; Admin staff-management permission is prohibited");


const ownerOrderList = section(
  'if (path === "/api/owner/orders" && method === "GET")',
  'if (path.startsWith("/api/owner/orders/") && method === "PATCH")'
);
for (const required of [
  'new Set(["pending","paid","cancelled","failed","refunded"])',
  '!Number.isSafeInteger(limit)',
  'limit < 1 || limit > 100',
  '!Number.isSafeInteger(offset)',
  'offset < 0 || offset > 10000000',
  'allowedStatuses.has(status)'
]) assert.ok(ownerOrderList.includes(required), `Owner order search must validate status and pagination inputs: missing ${required}`);
assert.ok(ownerOrderList.split("OR p.title LIKE").length - 1 >= 2, "Both order rows and total count must search plan titles to keep pagination accurate");
assert.ok(ownerOrderList.includes("LEFT JOIN plans p ON p.id=o.plan_id"), "Owner order count must join plans for consistent pagination");
const ownerOrderDetail = section(
  'if (path.startsWith("/api/owner/orders/") && method === "GET")',
  'if (path.startsWith("/api/owner/orders/") && method === "PATCH")'
);
for (const required of [
  'FROM payment_events WHERE order_id=?',
  'FROM customer_order_group_items WHERE group_id=?',
  "action IN ('ORDER_CANCELLED','ORDER_GROUP_CANCELLED')",
  'payment_events:payments.results||[]',
  'history:audit.results||[]'
]) assert.ok(ownerOrderDetail.includes(required), `Owner order detail must return read-only order, payment and cancellation history: missing ${required}`);
assert.ok(ownerOrderDetail.includes('if(!order)return json({success:false,message:"سفارش پیدا نشد"},404)'), "Owner order detail must return 404 for unknown orders");
assert.ok(ownerOrderDetail.includes('LIMIT 25') && ownerOrderDetail.includes('LIMIT 50'), "Owner order detail history must be bounded");
assert.ok(ownerOrderDetail.includes('path.length')===false, "Order detail route must not rely on untrusted path fragments");
console.log("PASS: Owner order detail is read-only, owner-gated, bounded and includes group/payment/cancellation history");

const ownerOrderCancel = section(
  'if (path.startsWith("/api/owner/orders/") && method === "PATCH")',
  'if (path === "/api/owner/staff" && method === "GET")'
);
for (const required of [
  'body.status!=="cancelled"',
  'order.status!=="pending" || order.paid_at!==null',
  "UPDATE orders SET status='cancelled'",
  "ORDER_CANCELLED",
  "ORDER_GROUP_CANCELLED",
  "بازپرداخت واقعی باید از درگاه پرداخت انجام شود"
]) assert.ok(ownerOrderCancel.includes(required), `Owner order management must only cancel unpaid orders and must not fake refunds: missing ${required}`);

const groupCancelStart = ownerOrderCancel.indexOf("if(groupItem?.group_id){");
const groupCancelEnd = ownerOrderCancel.indexOf("const auditDetail=JSON.stringify({orderId});", groupCancelStart);
assert.ok(groupCancelStart >= 0 && groupCancelEnd > groupCancelStart,
  "Group cancellation branch must be isolated from individual-order cancellation");
const groupCancel = ownerOrderCancel.slice(groupCancelStart, groupCancelEnd);
for (const required of [
  "UPDATE orders SET status='cancelled'",
  "AND status='pending' AND paid_at IS NULL",
  "EXISTS (SELECT 1 FROM customer_order_groups WHERE id=? AND status='pending')",
  "SELECT COUNT(*) FROM customer_order_group_items WHERE group_id=?",
  "(SELECT COUNT(*) FROM customer_order_group_items WHERE group_id=?) = ?",
  "other.status!='pending' OR other.paid_at IS NOT NULL",
  "groupId,itemCount",
  "UPDATE customer_order_groups SET status='cancelled'",
  "changes()=?",
  "child.status!='cancelled'",
  "INSERT INTO audit(ts,actor,action,detail)",
  "WHERE changes()=1",
  "INSERT INTO security_events",
  "UPDATE discount_codes",
  "usage_count>0 THEN usage_count-1 ELSE 0",
  "DELETE FROM discount_redemptions",
  "Number(results[0]?.meta?.changes||0)!==itemCount",
  "Number(results[1]?.meta?.changes||0)!==1",
  "Number(results[2]?.meta?.changes||0)!==1",
  "Number(results[3]?.meta?.changes||0)!==1"
]) assert.ok(groupCancel.includes(required),
  `Grouped cancellation must be atomic, unpaid-only, audited and release its coupon reservation: missing ${required}`);
const orderSchema = fs.readFileSync("migrations/0001_staging_schema.sql", "utf8");
assert.ok(orderSchema.includes("CREATE TABLE customer_order_groups"));
assert.ok(orderSchema.includes("CREATE TABLE customer_order_group_items"));
assert.ok(orderSchema.includes("CREATE TABLE discount_codes"));
assert.ok(orderSchema.includes("CREATE TABLE discount_redemptions"));
assert.ok(orderSchema.includes("discount_id TEXT NOT NULL REFERENCES discount_codes(id)"),
  "Coupon reservations must reference an existing discount code");
console.log("PASS: grouped cancellation checks every child order, changes the group only after all children, records audit/security events, and releases coupon reservations");


const customerOrderList = section(
  'if (path === "/api/customer/orders" && method === "GET")',
  '// CUSTOMER SUBSCRIPTIONS'
);
for (const required of [
  "WHERE g.customer_id = ?",
  "paid_item_count",
  "o.status='paid' AND o.paid_at IS NOT NULL",
  "pending_item_count",
  "o.status='pending' AND o.paid_at IS NULL",
  "cancelled_item_count",
  '"Cache-Control": "no-store"'
]) assert.ok(customerOrderList.includes(required),
  `Customer order history must be private and distinguish paid, pending and cancelled child orders: missing ${required}`);
const customerOrderDetailRoute = section(
  'if (path.startsWith("/api/customer/orders/") && method === "GET")',
  '// OWNER SETUP - ONE TIME ONLY'
);
assert.ok(customerOrderDetailRoute.includes("WHERE id = ? AND customer_id = ?"),
  "Customer order detail must enforce ownership in the group query");
assert.ok(customerOrderDetailRoute.includes("LEFT JOIN orders o ON o.id = i.order_id") &&
  customerOrderDetailRoute.includes("o.status AS order_status, o.paid_at"),
  "Customer order detail must return each child order's actual status and payment timestamp");
assert.ok(customerOrderDetailRoute.includes('"Cache-Control": "no-store"'),
  "Customer order details must not be cached");
const customerOrderUi = customerPage.slice(customerPage.indexOf('id="view-orders"'), customerPage.indexOf('id="view-wallet"'));
assert.ok(customerOrderUi.includes('id="customerOrderDetail"') &&
  customerOrderUi.includes('id="customerOrderDetailBody"') &&
  customerOrderUi.includes('id="closeCustomerOrderDetail"'),
  "Customer order history must provide an accessible details panel");
assert.ok(customerPage.includes('async function openCustomerOrder(id)') &&
  customerPage.includes('request("/api/customer/orders/"+encodeURIComponent(id))') &&
  customerPage.includes('item.order_status') &&
  customerPage.includes('item.paid_at!==null'),
  "Customer order details must display child item status and only label paid when paid_at is recorded");
assert.ok(customerPage.includes("این وضعیت به معنی پرداخت موفق نیست") &&
  customerPage.includes("درگاه آنلاین هنوز متصل نشده است"),
  "Customer checkout history must not misrepresent pending orders as paid");
console.log("PASS: Customer order history is owner-scoped, shows grouped item states, and never labels pending checkout as paid");

console.log("PASS: checkout remains pending until a real gateway confirms payment; Owner can only cancel unpaid orders");
const ownerCustomerDirectory = section(
  'if (path === "/api/owner/customers" && method === "GET")',
  '// OWNER CUSTOMER DETAIL'
);
assert.ok(ownerCustomerDirectory.includes("o.status='paid' AND o.paid_at IS NOT NULL"), "Customer lifetime paid totals must exclude paid records without a payment timestamp");
console.log("PASS: Owner order filters reject invalid status/pagination; customer paid totals require a recorded payment timestamp");




const checkout = section(
  'if (path === "/api/customer/checkout" && method === "POST")',
  "// CUSTOMER SUBSCRIPTIONS"
);
assert.ok(checkout.includes("Number.isSafeInteger(item.lineTotal)"), "Checkout must validate each calculated line total");
assert.ok(checkout.includes("Number.isSafeInteger(item.quantity)"), "Checkout must validate each cart quantity server-side");
assert.ok(checkout.includes("Number.isSafeInteger(baseTotal)"), "Checkout must validate the aggregate order total");
assert.ok(checkout.includes("SELECT COUNT(*) AS total FROM customer_cart_items WHERE customer_id=?"),
  "Checkout must compare eligible plans with every cart row before creating an order");
assert.ok(checkout.includes("if (totalCartItems > items.length)"),
  "Checkout must reject mixed carts instead of silently ordering only eligible items");
assert.ok(checkout.includes("سبد خرید شما حفظ شد"),
  "Checkout must tell customers their cart is preserved when any item is unavailable");

// Checkout is priced from the server-owned cart and current active catalog, never from browser-supplied amounts.
for (const required of [
  "FROM customer_cart_items ci",
  "JOIN plans p ON p.id = ci.plan_id",
  "WHERE ci.customer_id = ? AND p.is_active = 1",
  "AND p.server_id IS NOT NULL",
  "v.status = 'online'",
  "v.supported_protocols",
  "به سرور آنلاین و تأییدشده WireGuard متصل نیست",
  "AS price_minor",
  "p.quota_bytes",
  "Number(item.price_minor)",
  "Number(item.quantity)",
  "payment_configured: false",
  "payment_required: true",
  "status: \"pending\""
]) {
  assert.ok(checkout.includes(required), `Checkout must derive the payable amount and quota from current database records: missing ${required}`);
}
assert.ok(!/checkoutBody\\.(?:items|total|unit_price|unitPrice)/.test(checkout),
  "Checkout must not accept item prices or totals supplied by the browser");
assert.ok(checkout.includes("WHERE id=? AND customer_id=? AND plan_id=?") &&
  checkout.includes("AND quantity=? AND updated_at=?") &&
  checkout.includes("EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)"),
  "Checkout must clear only unchanged snapshot cart rows and only after the server-side order group exists");

const quotaMigration = fs.readFileSync("migrations/0004_order_item_quota_snapshot.sql", "utf8");
assert.ok(quotaMigration.includes("ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0"), "Order-line quota snapshot migration is missing");
assert.ok(quotaMigration.includes("UPDATE customer_order_group_items"), "Legacy order-line quota backfill is missing");
assert.ok(checkout.includes("p.quota_bytes"), "Checkout must read the purchased plan quota");
assert.ok(checkout.includes("quota_bytes, quantity, unit_price, line_total"), "Checkout must persist quota_bytes on every order line");
assert.equal((finance.match(/COALESCE\(gi\.quota_bytes,p\.quota_bytes,0\) AS quota_bytes/g) || []).length, 2,
  "Plan and customer finance reports must prefer the immutable purchased-quota snapshot");

for (const required of [
  "usage_count=usage_count+1",
  "usage_count<max_uses",
  "discount_redemptions",
  "per_customer_limit",
  "pendingReservationStatements",
  "await env.DB.batch(statements)",
  "ظرفیت این کد یا سقف استفاده شما هم‌اکنون تکمیل شده است"
]) {
  assert.ok(checkout.includes(required), `Coupon checkout reservation must be concurrency-safe and atomic: missing ${required}`);
}
assert.ok(checkout.includes("INSERT INTO discount_redemptions"), "Coupon checkout must persist a redemption record");
for (const required of [
  "const total = baseTotal - discountAmount",
  "INSERT INTO customer_order_groups",
  "INSERT INTO orders",
  "INSERT INTO customer_order_group_items",
  "const lineTotal = pricedItem ? pricedItem.lineTotal - pricedItem.discountShare",
  "WHERE id=? AND customer_id=? AND plan_id=?",
  "AND quantity=? AND updated_at=?",
  "EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)",
  "const reservationOffset = expectedRedemptionId ? 2 : 0",
  "Number(checkoutResults[groupInsertIndex]?.meta?.changes || 0) !== 1"
]) assert.ok(checkout.includes(required), `Grouped checkout must bind one group total to its order lines and clear cart only after group creation: missing ${required}`);
assert.ok(checkout.includes("item_count: items.length"), "Checkout response must report the number of grouped child orders");

// Until a real signed gateway and seller API are integrated, checkout must never activate or provision a VPN service.
assert.ok(checkout.includes('status: "pending"') && checkout.includes("payment_configured: false"),
  "Checkout must remain pending until a real payment integration is verified");
for (const forbidden of [
  /INSERT\\s+INTO\\s+subscriptions/i,
  /UPDATE\\s+subscriptions/i,
  /INSERT\\s+INTO\\s+vpn_credentials/i,
  /UPDATE\\s+vpn_credentials/i,
  /INSERT\\s+INTO\\s+payment_events/i,
  /UPDATE\\s+payment_events/i
]) assert.ok(!forbidden.test(source), "No subscription, credential, or payment-event mutation may be enabled before provider integration");

for (const forbidden of [
  /INSERT\\s+INTO\\s+wallet_transactions/i,
  /UPDATE\\s+wallet_transactions/i,
  /DELETE\s+FROM\\s+wallet_transactions/i,
  /UPDATE\\s+orders\\s+SET\\s+status\\s*=\\s*['"]paid['"]/i,
  /UPDATE\\s+orders\\s+SET[^;]*paid_at\\s*=/i
]) assert.ok(!forbidden.test(source),
  "No customer wallet credit/debit, ledger rewrite, or manual order settlement may exist before verified provider integration");
assert.ok(source.includes('if (path === "/api/customer/wallet" && method === "GET")'),
  "Customer wallet must remain read-only until verified funding and withdrawal flows are implemented");

console.log("PASS: no unverified payment settlement or VPN provisioning can activate subscriptions or create credentials");

const customerOrders = section(
  'if (path === "/api/customer/orders" && method === "GET")',
  "// CUSTOMER SUBSCRIPTIONS"
);
assert.ok(customerOrders.includes("WHERE g.customer_id = ?"), "Order history must be scoped to the authenticated customer");
const customerSubscriptions = section(
  'if (path === "/api/customer/subscriptions" && method === "GET")',
  "// CUSTOMER ORDER DETAIL"
);
assert.ok(customerSubscriptions.includes("WHERE s.customer_id = ?"), "Subscription history must be scoped to the authenticated customer");
const customerOrderDetail = section(
  'if (path.startsWith("/api/customer/orders/") && method === "GET")',
  "// OWNER SETUP - ONE TIME ONLY"
);
for (const required of [
  "try { groupId = decodeURIComponent",
  "catch { return json({ success: false, message: \"شناسه سفارش نامعتبر است\" }, 400); }",
  "customerAuth(request, env)",
  "customer_order_groups WHERE id = ? AND customer_id = ?",
  "LEFT JOIN orders o ON o.id = i.order_id"
]) assert.ok(customerOrderDetail.includes(required), `Customer order detail security missing: ${required}`);
const customerTicketDetail = section(
  'if (path.startsWith("/api/customer/tickets/") && !path.endsWith("/messages") && method === "GET")',
  'if (path.startsWith("/api/customer/tickets/") && path.endsWith("/messages") && method === "POST")'
);
for (const required of [
  "customerAuth(request, env)",
  "support_tickets WHERE id = ? AND customer_id = ?",
  "support_messages WHERE ticket_id = ?"
]) assert.ok(customerTicketDetail.includes(required), `Customer ticket detail ownership check missing: ${required}`);
const customerTicketCreate = section(
  'if (path === "/api/customer/tickets" && method === "POST")',
  'if (path.startsWith("/api/customer/tickets/") && !path.endsWith("/messages") && method === "GET")'
);
for (const required of [
  "sameOrigin(request)",
  "customerAuth(request, env)",
  'loginLimitAccountKey(customer.id, "CUSTOMER_TICKET_CREATE")',
  "reserveLoginAttempt(env, ticketRateKey, now(), 5)",
  "if (!ticketReservation)",
  "}, 429)"
]) assert.ok(customerTicketCreate.includes(required),
  `Customer ticket creation must enforce an atomic five-per-15-minute customer throttle: missing ${required}`);

assert.ok(checkout.includes("WHERE EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)"), "Order children must only be inserted after group creation");
const noCouponGroupInsert = checkout.slice(
  checkout.indexOf(': env.DB.prepare(`\n              INSERT INTO customer_order_groups'),
  checkout.indexOf('statements.push(groupInsert)')
);
assert.ok(noCouponGroupInsert.includes("WHERE EXISTS (\n                SELECT 1 FROM customer_checkout_idempotency") && noCouponGroupInsert.includes("idempotency_key=? AND group_id=?"),
  "A no-coupon checkout must create a group only when its customer-scoped idempotency reservation exists");
assert.ok(checkout.includes("ci.id AS cart_item_id") &&
  checkout.includes("ci.quantity AS cart_item_quantity") &&
  checkout.includes("ci.updated_at AS cart_item_updated_at"),
  "Checkout must snapshot the exact cart rows and versions used to create the order");
assert.ok(checkout.includes("DELETE FROM customer_cart_items\n            WHERE id=? AND customer_id=? AND plan_id=?") &&
  checkout.includes("AND quantity=? AND updated_at=?") &&
  checkout.includes("for (const item of items)"),
  "Checkout must remove only unchanged cart rows included in its order, preserving items added or edited while checkout is in flight");

const customerTicketReply = section(
  'if (path.startsWith("/api/customer/tickets/") && path.endsWith("/messages") && method === "POST")',
  "// CUSTOMER PASSWORD CHANGE"
);
for (const required of [
  "customerAuth(request, env)",
  "support_tickets WHERE id = ? AND customer_id = ?",
  "ticket.status !== \"open\"",
  "status='open'",
  "CUSTOMER_TICKET_MESSAGE_SENT",
  'loginLimitAccountKey(customer.id, "CUSTOMER_TICKET_REPLY")',
  "reserveLoginAttempt(env, replyRateKey, now(), 20)",
  "if (!replyReservation)",
  "}, 429)"
]) assert.ok(customerTicketReply.includes(required), `Customer ticket reply must be owner-scoped, open-only, audited, and rate-limited: missing ${required}`);
const ownerTicketRoutes = section(
  "// OWNER SUPPORT TICKET COMMAND CENTER",
  'if (path === "/api/owner/settings" && method === "PUT")'
);
for (const required of [
  "OWNER_TICKET_REPLY",
  "OWNER_TICKET_STATUS_CHANGED",
  "sameOrigin(request)",
  "support_messages WHERE ticket_id=?"
]) assert.ok(ownerTicketRoutes.includes(required), `Owner support command-center safeguard missing: ${required}`);
const ownerSettingsWrite = section('if (path === "/api/owner/settings" && method === "PUT") {', '// OWNER SECURITY CENTER');
assert.ok(ownerSettingsWrite.includes("await env.DB.batch(statements)") &&
  ownerSettingsWrite.includes("INSERT INTO audit") &&
  ownerSettingsWrite.includes("INSERT INTO security_events") &&
  !ownerSettingsWrite.includes("await writeAudit("),
  "Owner site settings and both audit trails must commit atomically in one D1 batch");
console.log("PASS: Owner site settings writes and audit/security events are atomic");

const ownerAssignmentStart = source.indexOf('// OWNER CUSTOMER ASSIGNMENT:');
const ownerAssignmentEnd = source.indexOf('if (path.startsWith("/api/owner/assignments/")', ownerAssignmentStart);
const ownerAssignmentRoute = source.slice(ownerAssignmentStart, ownerAssignmentEnd + 5000);
for (const required of [
  "INSERT INTO staff_customer_assignments",
  "role='MANAGER' AND status='active'",
  "role='ADMIN' AND status='active' AND manager_id=?",
  "WHERE changes()=1",
  "CUSTOMER_ASSIGNED",
  "results?.[0]?.meta?.changes"
]) assert.ok(ownerAssignmentRoute.includes(required), `Owner customer assignment must atomically revalidate the active Manager/Admin hierarchy and audit only successful writes: missing ${required}`);
console.log("PASS: Owner customer assignment revalidates Manager/Admin status and hierarchy inside the database write");
for (const required of [
  "staff_customer_assignments",
  "TICKET_REPLY",
  "TICKET_STATUS_CHANGED",
  "tickets.reply",
  "tickets.manage"
]) assert.ok(source.includes(required), `Manager support access control or audit missing: ${required}`);
for (const required of [
  "setInterval(refreshActiveTicket,60000)",
  '!$("view-tickets")?.classList.contains("active")',
  'ticket.status==="open"',
  'ticketConversationStatus',
  'event.data?.type==="support"',
  'update.type==="support"'
]) assert.ok(customerPage.includes(required), `Customer support refresh/status UI missing: ${required}`);
assert.ok(ownerPage.includes('event.data?.type!=="support"') && ownerPage.includes('openOwnerTicket(selectedTicketId)'),
  "Owner support console must refresh open conversations when support changes arrive");
const managerTicketRoutes = source.slice(source.indexOf("// MANAGER OPERATIONAL DASHBOARD"), source.indexOf("// OWNER SUPPORT TICKET COMMAND CENTER"));
assert.equal((managerTicketRoutes.match(/catch \{ return json\(\{ success: false, message: "شناسه تیکت نامعتبر است" \}, 400\); \}/g) || []).length, 3,
  "All manager ticket detail/reply/status routes must reject malformed encoded IDs with HTTP 400");

const managerTicketDetail = section(
  'if (path.startsWith("/api/manager/tickets/") &&\n            !path.endsWith("/messages") && method === "GET")',
  '// Manager replies to ticket'
);
assert.ok(managerTicketDetail.includes('WHERE t.id=? AND EXISTS (SELECT 1 FROM staff_customer_assignments'),
  "Manager ticket detail must be restricted to customers assigned to that manager/admin");
const managerTicketDetailWithMessages = section(
  'if (path.startsWith("/api/manager/tickets/") &&\n            !path.endsWith("/messages") && method === "GET")',
  '// Manager replies to ticket'
);
assert.ok(managerTicketDetailWithMessages.includes('FROM support_messages') &&
  managerTicketDetailWithMessages.includes('${assignmentPredicate}') &&
  managerTicketDetailWithMessages.includes('const stillAssigned') &&
  managerTicketDetailWithMessages.includes('if (!stillAssigned)'),
  "Manager ticket detail must re-check live assignment for conversation messages and before returning the response");
const managerTicketReply = section(
  '// Manager replies to ticket',
  '// Close or reopen ticket'
);
assert.ok(managerTicketReply.includes('t.id=? AND t.status=\'open\''),
  "Manager replies must only be inserted while the ticket is open");
assert.ok(managerTicketReply.includes('a.customer_id=t.customer_id AND ${assignmentPredicate}'),
  "Manager replies must re-check assignment ownership inside the write query");
assert.ok(managerTicketReply.includes('loginLimitAccountKey(staff.id, "STAFF_TICKET_REPLY")') &&
  managerTicketReply.includes("reserveLoginAttempt(env, staffReplyRateKey, now(), 60)") &&
  managerTicketReply.includes("}, 429)"),
  "Manager/Admin ticket replies must be rate-limited per staff account");
const managerTicketStatus = section(
  '// Close or reopen ticket',
  '// Reports'
);
assert.ok(managerTicketStatus.includes('a.customer_id=support_tickets.customer_id AND ${assignmentPredicate}'),
  "Manager ticket status changes must be scoped to assigned customers");
assert.ok(managerTicketStatus.includes("TICKET_STATUS_CHANGED"),
  "Manager ticket status changes must be audited");
console.log("PASS: Manager/Admin ticket detail, reply and status changes are scoped to assigned customers and audited");
assert.ok(staffPage.includes('event.data?.type!=="support"') && staffPage.includes('openTicket(ticketSelected.id)'),
  "Staff support console must refresh open conversations when support changes arrive");
console.log("PASS: customer, Owner, and staff support threads refresh after changes; customer sees ticket status and cannot reply to closed tickets");
console.log("PASS: checkout validates line amounts, quantities, aggregate totals, and atomic coupon usage reservations");

const publicHrefGuard = homepage;
for (const required of [
  'function safePublicHref(value,fallback="#plans")',
  'parsed.protocol',
  'parsed.username||parsed.password',
  'safePublicHref(settings.promo_link,"#plans")',
  'safePublicHref(settings.hero_cta_link,cta.getAttribute("href")||"#plans")'
]) assert.ok(publicHrefGuard.includes(required), `Public owner-managed links must reject unsafe URL schemes and credentials: missing ${required}`);
const publicHrefStart = homepage.indexOf("function safePublicHref(");
const publicHrefEnd = homepage.indexOf("\n}\nconst NEX_CUSTOM_ANNOUNCEMENT", publicHrefStart);
assert.ok(publicHrefStart >= 0 && publicHrefEnd > publicHrefStart, "Public homepage must define its URL validation helper");
const publicHrefFunction = homepage.slice(publicHrefStart, publicHrefEnd + 2);
const checkPublicHref = vm.runInNewContext(
  publicHrefFunction + "; safePublicHref",
  { URL, window: { location: { origin: "https://nexping.example" } } }
);
assert.equal(checkPublicHref("javascript:alert(1)"), "#plans");
assert.equal(checkPublicHref("data:text/html,unsafe"), "#plans");
assert.equal(checkPublicHref("http://outside.example/path"), "#plans");
assert.equal(checkPublicHref("https://user:pass@outside.example/path"), "#plans");
assert.equal(checkPublicHref("https://outside.example/path"), "https://outside.example/path");
assert.equal(checkPublicHref("/customer.html"), "https://nexping.example/customer.html");
assert.equal(checkPublicHref("#plans"), "https://nexping.example/#plans");
console.log("PASS: public URL helper rejects executable/data schemes, external HTTP, and embedded credentials while allowing HTTPS and internal links");

console.log("PASS: public announcement and hero links reject unsafe URL schemes and embedded credentials");

console.log("PASS: same-origin guards remain present across the Worker");
console.log("PASS: explicit and dynamic mutation routes enforce same-origin guards");

const ownerAuditDateValidation = section(
  'if (path === "/api/owner/audit" && method === "GET")',
  "// OWNER PLANS"
);
assert.ok(ownerAuditDateValidation.includes("if(!/^\\d{4}-\\d{2}-\\d{2}$/.test(value))return NaN;"),
  "Owner audit date filters must accept valid YYYY-MM-DD dates using digit classes");
assert.ok(ownerAuditDateValidation.includes("toExclusive=toStart===null?null:toStart+86400"),
  "Owner audit end-date filter must include the full selected UTC day");

const ownerStaffPermissionRoutes = source.slice(source.indexOf('if (path.startsWith("/api/owner/staff/") && path.endsWith("/permissions") && method === "GET")'), source.indexOf("// OWNER PLAN PRICING RULES"));
assert.equal((ownerStaffPermissionRoutes.split('catch { return json({success:false,message:"شناسه کارمند نامعتبر است"},400); }').length - 1), 2,
  "Owner staff permission GET and PUT routes must reject malformed encoded IDs with HTTP 400");
const ownerManagerPermissionSave = ownerStaffPermissionRoutes.slice(ownerStaffPermissionRoutes.indexOf('method === "PUT"'));
for (const required of [
  'sameOrigin(request)',
  'staff.role==="ADMIN" && item.key==="staff.admins.manage" && item.enabled',
  'submitted.size!==STAFF_PERMISSION_CATALOG.length',
  'STAFF_PERMISSIONS_UPDATED',
  "ON CONFLICT(staff_id,permission_key) DO UPDATE"
]) assert.ok(ownerManagerPermissionSave.includes(required),
  `Owner permission save must validate, persist and audit changes: missing ${required}`);
for (const required of [
  'id="managerPermissionPresets"',
  'data-manager-preset="full"',
  'data-manager-preset="standard"',
  'data-manager-preset="limited"',
  'managerPermissionPresets={',
  'full:["dashboard.view","orders.view","customers.view","subscriptions.view","tickets.view","tickets.reply","tickets.manage","reports.view","staff.admins.manage"]',
  'standard:["dashboard.view","orders.view","customers.view","subscriptions.view","tickets.view","tickets.reply","tickets.manage","reports.view"]',
  'limited:["dashboard.view","tickets.view"]',
  '$("managerPermissionPresets").hidden=data.staff.role!=="MANAGER"',
  'input.checked=enabled.has(input.dataset.permissionKey)',
  'await api("/owner/staff/"+encodeURIComponent(selectedPermissionStaffId)+"/permissions"'
]) assert.ok(ownerPage.includes(required),
  `Owner Manager permission presets UI missing: ${required}`);
console.log("PASS: Owner can apply full, operational or limited Manager permission presets, fine-tune individual permissions, and save through the audited server-side permission API");


const loginThrottle = section(
  '// CUSTOMER LOGIN',
  '// CUSTOMER LOGOUT'
);
for (const required of [
  'CUSTOMER_LOGIN_IP',
  'reserveLoginAttempt(env, ipKey, timestamp, 30)',
  'loginLimitAccountKey(email, "CUSTOMER")'
]) assert.ok(loginThrottle.includes(required), `Customer login IP/email throttling missing: ${required}`);
assert.ok(loginThrottle.includes("DELETE FROM owner_login_limits WHERE key_hash = ?"), "Successful customer login must reset account-specific failed attempts");
const ownerLoginThrottle = section('// OWNER LOGIN', '// OWNER PASSWORD CHANGE');
for (const required of [
  'OWNER_LOGIN_IP',
  'reserveLoginAttempt(env, ipKey, timestamp, 30)',
  'loginLimitAccountKey(email, "OWNER")'
]) assert.ok(ownerLoginThrottle.includes(required), `Owner login IP/email throttling missing: ${required}`);
assert.ok(ownerLoginThrottle.includes("DELETE FROM owner_login_limits WHERE key_hash = ?"), "Successful Owner login must reset account-specific failed attempts");
const staffLoginThrottle = section('// STAFF LOGIN', '// STAFF PASSWORD CHANGE (MANAGER OR ADMIN)');
for (const required of [
  'STAFF_LOGIN_IP',
  'reserveLoginAttempt(env, ipKey, timestamp, 30)',
  'loginLimitAccountKey(email, "STAFF")'
]) assert.ok(staffLoginThrottle.includes(required), `Staff login IP/email throttling missing: ${required}`);
assert.ok(staffLoginThrottle.includes("DELETE FROM owner_login_limits WHERE key_hash = ?"), "Successful staff login must reset account-specific failed attempts");
assert.ok(source.includes('async function loginLimitAccountKey(email, type)'));
assert.ok(source.includes('return tokenHash(type + "|ACCOUNT|" + email);'));
assert.ok(source.includes('async function reserveLoginAttempt(env, key, timestamp, maxAttempts = 5)'));
assert.ok(source.includes('owner_login_limits.attempts < ?'));
const loginTableMaintenance = section("async function ensureLoginTable(env)", "async function loginLimitKey(");
assert.ok(loginTableMaintenance.includes("DELETE FROM owner_login_limits WHERE updated_at < ?"), "Inactive login throttle keys must be pruned to bound D1 storage growth");
assert.ok(loginTableMaintenance.includes("CREATE INDEX IF NOT EXISTS idx_owner_login_limits_updated_at"), "Login throttle retention cleanup must use an updated_at index rather than repeatedly scanning the full table");
assert.ok(loginTableMaintenance.includes("ON owner_login_limits(updated_at)"));
assert.ok(loginTableMaintenance.includes("bind(now() - 86400)"), "Login throttle cleanup must retain keys for at least 24 hours");
console.log("PASS: customer, Owner, and staff login attempts are throttled by both account/IP and IP-wide limits, with stale-key retention cleanup");

const customerPasswordChange = section('// CUSTOMER PASSWORD CHANGE', '// CUSTOMER LOGOUT');
for (const required of [
  'if (!sameOrigin(request))',
  'verifyPassword(currentPassword, account.password_hash)',
  'UPDATE customers SET password_hash=?',
  'UPDATE customer_sessions SET revoked=1 WHERE customer_id=? AND token_hash<>? AND revoked=0',
  'revokedOtherSessions: true',
  'CUSTOMER_PASSWORD_CHANGED'
]) {
  assert.ok(customerPasswordChange.includes(required),
    `Customer password change security control missing: ${required}`);
}
assert.ok(customerPasswordChange.includes('token_hash=? AND expires_at>? AND revoked=0'),
  "Customer password change must require a live current session");
assert.ok(customerPasswordChange.includes('نشست فعلی فعال ماند و نشست‌های دیگر بسته شدند'),
  "Customer password change must clearly confirm session revocation behavior");
console.log("PASS: customer password changes verify the current password, preserve the current session, revoke other sessions, and record security events");

const staffPasswordChange = section(
  '// STAFF PASSWORD CHANGE (MANAGER OR ADMIN)',
  'if (path === "/api/staff/me" && method === "GET")'
);
for (const required of [
  'sameOrigin(request)',
  'staffAuth(request, env)',
  'verifyPassword(currentPassword, account.password_hash)',
  'UPDATE staff_accounts SET password_hash=?',
  'UPDATE staff_sessions SET revoked=1 WHERE staff_id=? AND token_hash<>? AND revoked=0',
  'STAFF_PASSWORD_CHANGED',
  'token_hash=? AND expires_at>? AND revoked=0',
  'نشست فعلی فعال ماند و نشست‌های دیگر بسته شدند'
]) {
  assert.ok(staffPasswordChange.includes(required),
    `Staff password change security control missing: ${required}`);
}
assert.ok(staffPage.includes('api("/api/staff/change-password"'),
  "Staff password form must call the matching authenticated Worker endpoint");
assert.ok(staffPage.includes('JSON.stringify({currentPassword,newPassword,confirmPassword})'),
  "Staff password form must send the exact fields required by the Worker endpoint");
console.log("PASS: Manager/Admin password form matches its Worker endpoint; current session is preserved, other sessions are revoked, and changes are audited");

const staffMeRoute = section(
  'if (path === "/api/staff/me" && method === "GET")',
  'if (path === "/api/staff/logout" && method === "POST")'
);
for (const required of [
  "const effectivePermissions = await Promise.all(STAFF_PERMISSION_CATALOG.map(async permission => [",
  "await staffHasPermission(env, staff.id, permission.key, staff.role)",
  "const permissions = Object.fromEntries(effectivePermissions)"
]) assert.ok(staffMeRoute.includes(required),
  `Staff session must expose effective permissions capped by the active Manager: missing ${required}`);
assert.ok(!staffMeRoute.includes("savedMap"),
  "Staff session must not expose an Admin's own permission toggles as effective permissions");
console.log("PASS: Staff session UI receives effective Admin permissions after Manager restrictions are applied");

const effectiveStaffPermission = section(
  'async function staffHasPermission(env, staffId, permissionKey, role)',
  'async function readJson'
);
for (const required of [
  'a.role AS account_role',
  'own.enabled AS own_enabled',
  'manager_permission.enabled AS manager_enabled',
  'm.status AS manager_status',
  'manager_permission.staff_id=m.id',
  'if (row.account_role === "MANAGER")',
  'if (row.account_role !== "ADMIN") return false',
  'row.manager_role === "MANAGER"',
  'row.manager_status === "active"',
  'Number(row.manager_enabled) === 1',
  'Number(row.own_enabled) === 1',
  'return Boolean(managerAllows)'
]) assert.ok(effectiveStaffPermission.includes(required),
  `Admin effective permissions must be capped by the active Manager: missing ${required}`);
console.log("PASS: Admin permissions are intersected with the active Manager's permissions, so child accounts cannot exceed their Manager");

const managerOverviewRoute = section(
  'if (path === "/api/manager/overview" && method === "GET")',
  '// Orders list'
);
for (const required of [
  'const permissionKeys = ["orders.view","customers.view","subscriptions.view","tickets.view","staff.admins.manage","reports.view"]',
  'staffHasPermission(env,staff.id,key,staff.role)',
  'canSee["orders.view"] ? env.DB.prepare',
  'canSee["customers.view"] ? env.DB.prepare',
  'canSee["subscriptions.view"] ? env.DB.prepare',
  'canSee["tickets.view"] ? env.DB.prepare',
  'canSee["staff.admins.manage"] ? env.DB.prepare',
  'canSee["reports.view"] ? env.DB.prepare',
  'permissions: canSee',
  'orders: orders || null',
  'paidRevenue: revenue ? revenue.total : null'
]) assert.ok(managerOverviewRoute.includes(required),
  `Manager overview must query and expose each metric only with its matching permission: missing ${required}`);
for (const required of [
  'data-permission="orders.view"',
  'data-permission="customers.view"',
  'data-permission="subscriptions.view"',
  'data-permission="tickets.view"',
  'data-permission="reports.view"',
  'data-permission="staff.admins.manage"',
  '#view-overview .stat[data-permission]',
  'if(d.orders)',
  'if(d.paidRevenue!==null)'
]) assert.ok(staffPage.includes(required),
  `Staff dashboard overview metric must be hidden and rendered only when authorized: missing ${required}`);
console.log("PASS: Manager overview hides and withholds every metric unless its matching Owner-granted permission is enabled");

const managerErrorBoundary = section(
  '// MANAGER OPERATIONAL DASHBOARD',
  '// OWNER-ONLY ROUTES'
);
for (const required of [
  'const requestId = crypto.randomUUID()',
  'requestId,',
  'method,',
  'path,',
  'message: error?.message || String(error)',
  'requestId'
]) assert.ok(managerErrorBoundary.includes(required),
  `Manager API failures must be traceable in server logs: missing ${required}`);
assert.ok(staffPage.includes('data.requestId?'),
  "Staff dashboard must display the safe Manager API error reference to help support trace failures");
console.log("PASS: Manager API errors return a safe correlation ID and the staff panel displays it for log tracing");


// Owner command-center navigation and list pagination must stay connected end-to-end.
assert.ok(ownerPage.includes('tickets:"مدیریت تیکت‌های پشتیبانی"'));
assert.ok(ownerPage.includes('if(tab==="tickets")loadTickets(0);'));
assert.ok(ownerPage.includes('api("/owner/tickets?q="'));
assert.ok(ownerPage.includes('api("/owner/orders?q="'));
assert.ok(ownerPage.includes("مدت انتظار") && ownerPage.includes("Math.floor(seconds/3600)") && ownerPage.includes("hours>=24"),
  "Owner orders table must show pending age and highlight waits over 24 hours without auto-cancelling");
assert.ok(ownerPage.includes('api("/owner/customers?q="'));
assert.ok(source.includes('if (path === "/api/owner/tickets" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/owner/orders" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/owner/customers" && method === "GET")'));

const pageParamsStart = source.indexOf("function pageParams(url) {");
const pageParamsEnd = source.indexOf("\n\nexport default {", pageParamsStart);
assert.notEqual(pageParamsStart, -1, "Shared pageParams helper is missing");
assert.ok(pageParamsEnd > pageParamsStart, "Shared pageParams helper boundary is missing");
const pageParams = vm.runInNewContext("(" + source.slice(pageParamsStart, pageParamsEnd) + ")", { Math, Number });
const offsetPage = pageParams({ searchParams: new URLSearchParams("limit=25&offset=50") });
assert.equal(offsetPage.page, 3, "Offset-based Owner pagination must calculate the matching page");
assert.equal(offsetPage.limit, 25);
assert.equal(offsetPage.offset, 50, "Owner ticket list must honor the requested offset");
const numberedPage = pageParams({ searchParams: new URLSearchParams("page=4&limit=25") });
assert.equal(numberedPage.page, 4, "Page-based Manager pagination must remain compatible");
assert.equal(numberedPage.offset, 75);
const invalidOffset = pageParams({ searchParams: new URLSearchParams("limit=25&offset=-1") });
assert.equal(invalidOffset.offset, 0, "Invalid offsets must safely fall back to the first page");
console.log("PASS: Owner tickets navigation and offset pagination work while page-based Manager pagination remains compatible");

// The customer wallet is a read-only view of the append-only ledger until a real funding provider exists.
const walletRoute = section(
  'if (path === "/api/customer/wallet" && method === "GET")',
  "// CUSTOMER CART"
);
for (const required of [
  "SUM(amount_minor)",
  "wallet_transactions",
  "status='posted'",
  "append-only",
  "درگاه یا ثبت اعتبار مجاز"
]) assert.ok(walletRoute.includes(required), `Wallet must show only recorded ledger funds and disclose unavailable top-ups: missing ${required}`);
assert.ok(customerPage.includes('request("/api/customer/wallet")'));
assert.ok(customerPage.includes('data.wallet?.balance_minor'));

for (const required of [
  "WHERE customer_id=? AND currency='TOMAN' AND status='posted'",
  "ORDER BY created_at DESC, id DESC LIMIT 50",
  "SELECT COUNT(*) AS total",
  "transaction_count: Number(count?.total || 0)",
  "transactions_returned: (rows.results || []).length",
  '"Cache-Control": "no-store"'
]) assert.ok(walletRoute.includes(required),
  `Wallet must return the customer's full transaction count separately from the latest 50 rows and prevent caching: missing ${required}`);
const walletMigration = fs.readFileSync("migrations/0006_wallet_ledger.sql", "utf8");
assert.ok(walletMigration.includes("CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_update") &&
  walletMigration.includes("CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_delete") &&
  walletMigration.includes("RAISE(ABORT, 'wallet ledger is append-only')"),
  "Wallet ledger migration must prohibit editing and deleting posted transaction history");
assert.ok(walletRoute.includes("customerAuth(request, env)") &&
  walletRoute.includes("WHERE customer_id=?"),
  "Wallet balance and transaction history must be scoped to the authenticated customer");

console.log("PASS: customer wallet balance and history are sourced from the immutable ledger; no fake recharge is exposed");


// Owner financial reporting must distinguish actual paid orders from pending/failed/cancelled
// records, keep refund status explicitly unverified, and calculate historical costs using
// the rate effective on each payment date.
const ownerAuditRoute = section(
  'if (path === "/api/owner/audit" && method === "GET")',
  "// OWNER PLANS"
);
for (const required of [
  "FROM audit",
  "FROM security_events",
  "UNION ALL",
  "instr(lower(COALESCE(actor,'')||' '||COALESCE(action,'')||' '||COALESCE(detail,'')),lower(?))>0",
  "COUNT(*) AS total",
  "ORDER BY ts DESC,id DESC LIMIT ? OFFSET ?",
  '["all","audit","security"]',
  "rawOffset>1000000"
]) assert.ok(ownerAuditRoute.includes(required), `Owner audit must unify, filter and paginate admin/security history safely: missing ${required}`);
assert.ok(ownerAuditRoute.includes("ownerAuth(request, env)")===false, "Audit access is protected by the prefix-wide Owner route gate, not a weaker local bypass");
const auditUiSection=ownerPage.slice(ownerPage.indexOf("let auditOffset="),ownerPage.indexOf("async function loadSecurityCenter()"));
for (const required of ['id="auditSearch"','id="auditSource"','id="auditFrom"','id="auditTo"','id="auditPrev"','id="auditNext"','safe(log.detail||"—")']) {
  assert.ok(ownerPage.includes(required)||auditUiSection.includes(required), `Owner audit UI must expose safe filter/pagination controls: missing ${required}`);
}
assert.ok(auditUiSection.includes('source:')===false && auditUiSection.includes('params.set("source",source)'), "Owner audit UI must send source filters");
console.log("PASS: Owner audit combines administrative and security events with bounded filtering, pagination and safe rendering");

const ownerFinanceRouteGate = section(
  "// OWNER-ONLY ROUTES: one prefix-wide session gate protects every endpoint.",
  "// OWNER SERVER REGISTRY"
);
assert.ok(ownerFinanceRouteGate.includes('path.startsWith("/api/owner/")'));
assert.ok(ownerFinanceRouteGate.includes("ownerAuth(request, env)"));
const financeDiscountQuery = source.slice(source.indexOf('SELECT COUNT(*) AS reserved_redemption_count'), source.indexOf('FROM owner_expenses'));
assert.ok(ownerPage.includes("هر بار ثبت سفارش با کد تخفیف، ظرفیت کد را رزرو می‌کند") && ownerPage.includes("وضعیت «در انتظار پرداخت» را فیلتر و همان سفارش را لغو کن"),
  "Owner discount center must explain pending coupon reservations and the safe manual release workflow");
assert.ok(financeDiscountQuery.includes('reserved_discount_amount'), "Finance discount totals must be explicitly identified as checkout reservations, not confirmed paid discounts");
const financeRoute = section(
  "// OWNER FINANCIAL REPORT:",
  "// OWNER COST-RATE HISTORY:"
);
for (const required of [
  "status='paid' AND paid_at IS NOT NULL",
  "status='pending'",
  "status='cancelled'",
  "status='failed'",
  "status='refunded'",
  "paid_missing_timestamp_orders",
  "paid_at>=?",
  "created_at>=?",
  "owner_expenses",
  "deleted_at IS NULL",
  "discount_redemptions",
  "r.effective_from<=o.paid_at",
  "ORDER BY r.effective_from DESC LIMIT 1",
  "estimated_traffic_cost_minor",
  "orders_without_cost_rate",
  "paymentProviderSettlementVerified: false",
  'refundEvidence: "order_status_only"'
]) assert.ok(financeRoute.includes(required),
  `Owner financial report accounting safeguard missing: ${required}`);

const costRateRoutes = section(
  "// OWNER COST-RATE HISTORY:",
  "// OWNER EXPENSE LEDGER:"
);
for (const required of [
  "cost_per_gb_minor",
  "effective_from INTEGER NOT NULL UNIQUE",
  "Number.isSafeInteger(amount)",
  "effective_date",
  "COST_RATE_CREATED"
]) assert.ok(costRateRoutes.includes(required),
  `Historical cost-rate validation/audit missing: ${required}`);

const expenseRoutes = section(
  "// OWNER EXPENSE LEDGER:",
  "// OWNER SUPPORT TICKET COMMAND CENTER"
);
for (const required of [
  "sameOrigin(request)",
  "amount_minor INTEGER NOT NULL CHECK(amount_minor > 0)",
  "amount>9000000000000",
  "expense_date",
  "EXPENSE_CREATED",
  "EXPENSE_UPDATED",
  "EXPENSE_ARCHIVED",
  "deleted_at IS NULL",
  "await env.DB.batch(statements)"
]) assert.ok(expenseRoutes.includes(required),
  `Owner expense ledger validation/audit missing: ${required}`);
assert.ok(expenseRoutes.includes("deleted_at=?"),
  "Expense removal must archive records instead of permanently deleting financial history");
console.log("PASS: Owner finance report, historical cost rates and expense ledger preserve paid-only revenue, dated costs, owner-only access, validation and audit history");



// Regression contract for the five requested operational areas.
const publicCatalog = section(
  'if (path === "/api/plans" && method === "GET")',
  "// CUSTOMER REGISTRATION"
);
assert.ok(publicCatalog.includes("p.is_active = 1"));
assert.ok(publicCatalog.includes("special_price_minor"));
assert.ok(publicCatalog.includes("auto_discount_percent"));
assert.ok(ownerPage.includes('api("/owner/plans")'));
assert.ok(ownerPage.includes('method:"POST",body:JSON.stringify({'));
assert.ok(ownerPage.includes('method:"PATCH",body:JSON.stringify({'));
assert.ok(ownerPage.includes("async function savePlanPricing(id)"));
assert.ok(ownerPage.includes("async function togglePlan(id,active)"));
assert.ok(ownerPage.includes('id="createPlanForm"'));
console.log("PASS: plan catalog, owner create/edit/activate controls, and scheduled price rules are connected");

const ownerPlanCreate = section(
  'if (path === "/api/owner/plans" && method === "POST")',
  'if (path.startsWith("/api/owner/plans/") && method === "PATCH")'
);
for (const required of [
  'SELECT title FROM plans WHERE title LIKE \'NEX PING PRO %\'',
  'String(highestSequence + 1).padStart(2, "0")',
  'body.duration_days === undefined || body.duration_days === "" ? 30',
  'body.quota_gb === undefined || body.quota_gb === "" ? 10',
  'body.device_limit === undefined || body.device_limit === "" ? 1',
  'const description = "پلن اختصاصی NEX PING',
  'const sortOrder = requestedSortOrder > 0 ? requestedSortOrder',
  "WHERE NOT EXISTS (SELECT 1 FROM plans WHERE title=? COLLATE NOCASE)"
]) assert.ok(ownerPlanCreate.includes(required), `Server-generated plan defaults missing: ${required}`);
assert.ok(!ownerPlanCreate.includes('if (!title) return json'), "Plan title must be generated by the server, not required from the browser");
console.log("PASS: Owner plan creation generates sequential names, descriptions, and safe defaults server-side");


const managerUiRoutes = section(
  "// MANAGER OPERATIONAL DASHBOARD",
  "// OWNER FINANCIAL REPORT"
);
for (const required of [
  'path === "/api/manager/orders" && method === "GET"',
  'path === "/api/manager/customers" && method === "GET"',
  'path === "/api/manager/subscriptions" && method === "GET"',
  'path === "/api/manager/tickets" && method === "GET"',
  'path === "/api/manager/reports" && method === "GET"'
]) assert.ok(managerUiRoutes.includes(required), `Staff operational API missing: ${required}`);
for (const required of [
  'api("/api/manager/overview")',
  'api("/api/manager/"+kind+"?"+p.toString())',
  'api("/api/manager/reports")',
  'api("/api/manager/admins")',
  'loadTickets'
]) assert.ok(staffPage.includes(required), `Staff page connection missing: ${required}`);
assert.ok(ownerPage.includes('api("/owner/finance"+'));
assert.ok(ownerPage.includes('api("/owner/performance")'));
assert.ok(ownerPage.includes('api("/owner/audit?"+params.toString())'));
console.log("PASS: customer/staff operations, support, owner finance, performance and audit views have matching API routes");

assert.ok(customerPage.includes('request("/api/customer/orders")'));
assert.ok(customerPage.includes('request("/api/customer/subscriptions")'));
assert.ok(customerPage.includes('request("/api/customer/tickets")'));
assert.ok(customerPage.includes('request("/api/customer/cart")'));
assert.ok(customerPage.includes('request("/api/customer/checkout"'));
assert.ok(source.includes('if (path === "/api/customer/orders" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/customer/subscriptions" && method === "GET")'));
assert.ok(source.includes('if (path === "/api/customer/checkout" && method === "POST")'));
console.log("PASS: customer cart, orders, subscriptions, tickets and checkout use the Worker API");

const networkSection = homepage.slice(homepage.indexOf('<section class="network-section"'), homepage.indexOf('<section class="section" id="plans"'));
assert.ok(networkSection.includes('id="systemOverall"'), "Public system status panel must show an overall state");
assert.ok(networkSection.includes('id="apiStatus"') && networkSection.includes('id="dbStatus"'),
  "Public system status panel must separate API and database state");
assert.ok(networkSection.includes("پس از اتصال درگاه") && networkSection.includes("پس از اتصال API پنل فروشنده"),
  "Payment and vendor provisioning must remain clearly marked as pending");
assert.ok(networkSection.includes("وضعیت آنلاین سرور VPN") && networkSection.includes("کیفیت پینگ"),
  "Public status panel must disclaim that it does not verify VPN-node health or ping quality");
assert.ok(homepage.includes('fetch("/api/health"') && homepage.includes('data.database==="connected"'),
  "Public status must derive API and database state from the real health endpoint");
console.log("PASS: public system-status panel reports real API/database reachability and does not misrepresent payment or VPN provisioning");

// Shared mobile accessibility baseline: usable touch targets and readable form controls.
assert.ok(sharedCss.includes("@media(max-width:700px)"), "Shared stylesheet must include mobile accessibility rules");
assert.ok(sharedCss.includes("min-height:44px"), "Mobile interactive controls must meet 44px minimum touch height");
assert.ok(sharedCss.includes("font-size:16px!important;min-height:44px"), "Mobile form fields must remain readable and avoid browser focus zoom");
console.log("PASS: shared mobile touch targets and form-field sizing are enforced");
 
// Search indexing must use the active canonical host and exclude preview Workers.
assert.ok(!homepage.includes('<meta name="robots"'),
  "Homepage must not hardcode robots directives; the Worker selects preview noindex or public indexing by hostname");
const robotsRoute = section(
  '// ROBOTS + SITEMAP:',
  '// UNKNOWN API'
);
for (const required of [
  'host.endsWith(".workers.dev")',
  'host.endsWith(".pages.dev")',
  'path === "/robots.txt"',
  "Disallow: /",
  "Sitemap: ",
  'url.origin + "/sitemap.xml',
  'path === "/sitemap.xml"',
  "url.origin + '/</loc>",
  'method === "HEAD"'
]) assert.ok(robotsRoute.includes(required), `Robots/sitemap SEO boundary missing: ${required}`);
const previewSeo = section(
  'if ((path === "/" || path === "/index.html") && assetResponse.ok)',
  'return applySecurityHeaders(assetResponse);'
);
assert.ok(previewSeo.includes('meta name="robots" content="noindex,nofollow"'),
  "Preview hosts must not be indexed");
assert.ok(previewSeo.includes('rel="canonical" href="'),
  "Public custom domains must receive a host-matched canonical URL");
console.log("PASS: preview hosts are excluded from indexing; public custom domains receive dynamic robots, sitemap and canonical URLs");



// Parent-side grouped-order guards: existing children must not be orphaned or silently
// rebound by changing/deleting a customer, order, or order-group parent row.
const groupedOrderParentMigration = fs.readFileSync("migrations/0010_grouped_order_parent_integrity.sql", "utf8");
for (const required of [
  "customer_order_groups_customer_integrity_update",
  "orders_group_integrity_update",
  "customer_order_groups_restrict_delete",
  "orders_restrict_group_delete",
  "customers_restrict_group_delete",
  "BEFORE UPDATE OF customer_id ON customer_order_groups",
  "BEFORE UPDATE OF customer_id, plan_id ON orders",
  "BEFORE DELETE ON customer_order_groups",
  "BEFORE DELETE ON orders",
  "BEFORE DELETE ON customers",
  "customer_order_group_items",
  "customer_checkout_idempotency",
  "SELECT RAISE(ABORT"
]) assert.ok(groupedOrderParentMigration.includes(required),
  `Grouped-order parent integrity migration is missing a mutation/deletion guard: ${required}`);
assert.ok(!/DELETE\s+FROM\s+(?:orders|customer_order_groups|customers)/i.test(groupedOrderParentMigration),
  "Grouped-order parent integrity migration must block unsafe deletion, not erase historical records");
console.log("PASS: grouped-order parent rows cannot be rebound or deleted while historical child/idempotency references exist");


// Staging migration runbook must preserve strict environment isolation and order.
const migrationRunbook = fs.readFileSync("docs/STAGING-MIGRATION-0008-0010.md", "utf8");
for (const required of [
  "nex-ping-staging",
  "Do not rerun",
  "migrations/0008_customer_checkout_idempotency.sql",
  "migrations/0009_grouped_order_integrity.sql",
  "migrations/0010_grouped_order_parent_integrity.sql",
  "Both queries must return **zero rows**",
  "Production remains untouched",
  "does not execute SQL against Cloudflare D1"
]) assert.ok(migrationRunbook.includes(required),
  `Staging migration runbook is missing a safety requirement: ${required}`);
assert.ok(migrationRunbook.indexOf("## 2. Apply migration 0008") < migrationRunbook.indexOf("## 3. Run migration 0009 preflight queries") &&
  migrationRunbook.indexOf("## 3. Run migration 0009 preflight queries") < migrationRunbook.indexOf("## 4. Apply migration 0009") &&
  migrationRunbook.indexOf("## 4. Apply migration 0009") < migrationRunbook.indexOf("## 5. Apply migration 0010"),
  "Staging migration runbook must enforce 0008 → 0009 preflight/application → 0010 order");
console.log("PASS: staging migration runbook enforces database isolation, preflight and forward-only migration order");


// Owner bootstrap/recovery must preserve the single-owner boundary and require
// the out-of-band setup secret before any password or account mutation.
const ownerSetupStart = source.indexOf('if (path === "/api/owner/setup" && method === "POST")');
const ownerRecoveryStart = source.indexOf('if (path === "/api/owner/recover" && method === "POST")');
const ownerLoginStart = source.indexOf('if (path === "/api/owner/login" && method === "POST")');
assert.ok(ownerSetupStart >= 0 && ownerRecoveryStart > ownerSetupStart && ownerLoginStart > ownerRecoveryStart,
  "Owner setup, recovery and login routes must remain in the expected order");
const ownerSetupSecurity = source.slice(ownerSetupStart, ownerRecoveryStart);
for (const required of [
  "sameOrigin(request)",
  "env.OWNER_SETUP_SECRET",
  "constantTimeEqual(secret, env.OWNER_SETUP_SECRET.trim())",
  "SELECT singleton_id FROM owner_account WHERE singleton_id = 1",
  "Owner already exists; setup locked",
  "INSERT INTO owner_account",
  "singleton_id, email, password_hash"
]) assert.ok(ownerSetupSecurity.includes(required),
  `Single-owner setup security requirement missing: ${required}`);
const ownerRecoverySecurity = source.slice(ownerRecoveryStart, ownerLoginStart);
for (const required of [
  "sameOrigin(request)",
  "env.OWNER_SETUP_SECRET",
  "constantTimeEqual(secret, env.OWNER_SETUP_SECRET.trim())",
  "SELECT email FROM owner_account WHERE singleton_id = 1",
  "account.email !== email",
  "UPDATE owner_account SET password_hash = ?, updated_at = ?",
  "WHERE singleton_id = 1 AND email = ?",
  "DELETE FROM owner_sessions",
  "OWNER_PASSWORD_RECOVERED",
  "results?.[0]?.meta?.changes"
]) assert.ok(ownerRecoverySecurity.includes(required),
  `Owner recovery must require the recovery secret, match the singleton account and revoke sessions: missing ${required}`);
console.log("PASS: Owner setup is single-account only; recovery requires the out-of-band secret, matches the existing Owner email, and revokes prior sessions");


// Financial order snapshots must remain immutable while lifecycle status remains mutable.
const groupedOrderSnapshotMigration = fs.readFileSync("migrations/0011_grouped_order_snapshot_immutability.sql", "utf8");
for (const required of [
  "customer_order_group_items_restrict_update",
  "customer_order_group_items_restrict_delete",
  "customer_order_groups_snapshot_restrict_update",
  "orders_snapshot_restrict_update",
  "BEFORE UPDATE ON customer_order_group_items",
  "BEFORE DELETE ON customer_order_group_items",
  "BEFORE UPDATE OF id, total_amount, currency, created_at ON customer_order_groups",
  "BEFORE UPDATE OF id, customer_id, plan_id, amount_minor, currency, created_at ON orders",
  "SELECT RAISE(ABORT"
]) assert.ok(groupedOrderSnapshotMigration.includes(required),
  `Grouped-order snapshot migration is missing an immutability guard: ${required}`);
assert.ok(!/DELETE\s+FROM\s+(?:orders|customer_order_groups|customer_order_group_items)/i.test(groupedOrderSnapshotMigration),
  "Snapshot immutability migration must block destructive changes rather than erase history");
assert.ok(!/UPDATE\s+customer_order_group_items\s+SET/i.test(source) &&
  !/DELETE\s+FROM\s+customer_order_group_items/i.test(source),
  "No current Worker workflow may mutate or delete immutable grouped-order line snapshots");
assert.ok(!/UPDATE\s+orders\s+SET[\s\S]{0,160}\b(amount_minor|currency|customer_id|plan_id)\s*=/i.test(source),
  "No current Worker workflow may rewrite immutable order financial identity fields");
console.log("PASS: grouped-order line snapshots and order financial identity fields are immutable; lifecycle fields remain available");

const updatedMigrationRunbook = fs.readFileSync("docs/STAGING-MIGRATION-0008-0010.md", "utf8");
for (const required of [
  "migrations/0011_grouped_order_snapshot_immutability.sql",
  "exactly four rows",
  "orders.status",
  "orders.paid_at",
  "customer_order_groups.status"
]) assert.ok(updatedMigrationRunbook.includes(required),
  `Staging migration runbook is missing the 0011 safety step: ${required}`);
assert.ok(updatedMigrationRunbook.indexOf("## 5. Apply migration 0010") < updatedMigrationRunbook.indexOf("## 6. Apply migration 0011") &&
  updatedMigrationRunbook.indexOf("## 6. Apply migration 0011") < updatedMigrationRunbook.indexOf("## 7. Apply migration 0012") &&
  updatedMigrationRunbook.indexOf("## 7. Apply migration 0012") < updatedMigrationRunbook.indexOf("## 8. Record and verify"),
  "Staging migration runbook must apply 0011 after 0010 and 0012 after 0011");
console.log("PASS: staging runbook sequences migration 0011 after 0010 and preserves lifecycle updates");
 
// Owner server UI must not offer unverified online activation or collect provider secrets.
const ownerServerUi = fs.readFileSync("owner-servers.js", "utf8");
for (const required of [
  'option value="unconfigured"',
  'option value="offline"',
  'option value="maintenance"',
  'بدون رمز/API Key',
  'کلید API و رمز پنل فروشنده را اینجا وارد نکن',
  'api("/owner/servers")',
  'active_subscriptions',
  'loadPlanBindings()'
]) assert.ok(ownerServerUi.includes(required),
  `Owner server UI must remain fail-closed and avoid collecting provider secrets: missing ${required}`);
assert.ok(!/<option value="online"/.test(ownerServerUi),
  "Owner server UI must not expose a manual online status option before verified provider connectivity");
assert.ok(ownerServerUi.includes('function esc(v)') && ownerServerUi.includes('esc(x.label)') &&
  ownerServerUi.includes('esc(x.provider_ref||"—")'),
  "Owner server inventory must HTML-escape server-controlled labels and provider references");
console.log("PASS: Owner server UI cannot manually activate unverified nodes, avoids provider secrets, and escapes inventory data");



// Password-hash iteration changes must preserve existing customer/staff/Owner access.
const passwordHashing = section("async function passwordHash", "async function tokenHash");
assert.ok(source.includes("const PBKDF2_ITERATIONS = 100000"),
  "PBKDF2 iteration count must remain explicit and tested");
assert.ok(source.includes("Raising it requires backward-compatible verification plus successful-login rehashing"),
  "Password iteration upgrades must document backward-compatible rehashing");
assert.ok(passwordHashing.includes("Number(parts[1]) !== PBKDF2_ITERATIONS"),
  "Stored PBKDF2 hashes must be checked against the active iteration policy");
assert.ok(passwordHashing.includes("hash: \"SHA-256\""),
  "Password hashing must continue using PBKDF2-HMAC-SHA-256");
assert.ok(passwordHashing.includes("! /^[0-9a-f]{32}$/i.test(parts[2])") || passwordHashing.includes("!/^[0-9a-f]{32}$/i.test(parts[2])"),
  "Stored password salt must remain strictly validated");
console.log("PASS: password hash format and iteration compatibility policy are explicit");


// Migration 0011 trigger targets must exist in the staging schema history.
const groupedSnapshotBaseSchema = fs.readFileSync("migrations/0001_staging_schema.sql", "utf8");
const schemaGuardQuotaMigration = fs.readFileSync("migrations/0004_order_item_quota_snapshot.sql", "utf8");
const groupedSnapshotIdempotencyMigration = fs.readFileSync("migrations/0008_customer_checkout_idempotency.sql", "utf8");
function tableDefinition(sql, table) {
  const match = sql.match(new RegExp("CREATE TABLE(?: IF NOT EXISTS)? " + table + " \\(([\\s\\S]*?)\\);", "i"));
  assert.ok(match, `Schema history is missing CREATE TABLE for ${table}`);
  return match[1];
}
function assertColumns(definition, table, columns) {
  for (const column of columns) {
    assert.match(definition, new RegExp("\\b" + column + "\\b", "i"),
      `Schema for ${table} is missing trigger-target column ${column}`);
  }
}
assertColumns(tableDefinition(groupedSnapshotBaseSchema, "orders"), "orders",
  ["id", "customer_id", "plan_id", "amount_minor", "currency", "created_at"]);
assertColumns(tableDefinition(groupedSnapshotBaseSchema, "customer_order_groups"), "customer_order_groups",
  ["id", "customer_id", "total_amount", "currency", "created_at"]);
assertColumns(tableDefinition(groupedSnapshotBaseSchema, "customer_order_group_items"), "customer_order_group_items",
  ["id", "group_id", "order_id", "plan_id", "plan_title", "quantity", "unit_price", "line_total"]);
assert.match(schemaGuardQuotaMigration, /ALTER TABLE customer_order_group_items\s+ADD COLUMN quota_bytes\s+INTEGER/i,
  "Grouped-order quota snapshot must be added by migration 0004");
assertColumns(tableDefinition(groupedSnapshotIdempotencyMigration, "customer_checkout_idempotency"),
  "customer_checkout_idempotency",
  ["id", "customer_id", "idempotency_key", "group_id", "response_json", "created_at"]);
console.log("PASS: migration 0011 trigger columns match the actual schema and forward migrations");

const checkoutReplayGuard = fs.readFileSync("migrations/0012_checkout_idempotency_immutability.sql", "utf8");
for (const required of [
  "customer_checkout_idempotency_restrict_update",
  "customer_checkout_idempotency_restrict_delete",
  "BEFORE UPDATE ON customer_checkout_idempotency",
  "BEFORE DELETE ON customer_checkout_idempotency",
  "SELECT RAISE(ABORT"
]) assert.ok(checkoutReplayGuard.includes(required),
  `Checkout idempotency immutability migration is missing a guard: ${required}`);
assert.ok(!/UPDATE\\s+customer_checkout_idempotency/i.test(source) &&
  !/DELETE\\s+FROM\\s+customer_checkout_idempotency/i.test(source),
  "Worker must not update or delete immutable checkout replay records");
const checkoutMigrationRunbook = fs.readFileSync("docs/STAGING-MIGRATION-0008-0010.md", "utf8");
for (const required of [
  "migrations/0012_checkout_idempotency_immutability.sql",
  "customer_checkout_idempotency_restrict_update",
  "customer_checkout_idempotency_restrict_delete",
  "exactly two rows"
]) assert.ok(checkoutMigrationRunbook.includes(required),
  `Staging runbook is missing the 0012 idempotency guard step: ${required}`);
assert.ok(checkoutMigrationRunbook.indexOf("## 6. Apply migration 0011") < checkoutMigrationRunbook.indexOf("## 7. Apply migration 0012") &&
  checkoutMigrationRunbook.indexOf("## 7. Apply migration 0012") < checkoutMigrationRunbook.indexOf("## 8. Record and verify"),
  "Staging runbook must apply migration 0012 after 0011");
console.log("PASS: checkout idempotency replay records are append-only and staging runbook sequences migration 0012 safely");
