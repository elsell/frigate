// Signs in to a running container with a real browser.
// usage: node smoke.mjs BASE_URL ADMIN_PASSWORD PROVIDER_CONTROL_URL
import { strict as assert } from "node:assert";
import { createRequire } from "node:module";

const require = createRequire(new URL("../../web/package.json", import.meta.url));
const { chromium } = require("@playwright/test");

const [site, adminPassword, control] = process.argv.slice(2);

const setClaims = async (claims) => {
  const res = await fetch(control, {
    method: "POST",
    body: JSON.stringify(claims),
  });
  assert.equal(res.status, 200);
};

const browser = await chromium.launch();

async function withPage(fn) {
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await fn(page, context);
  } catch (e) {
    await page.screenshot({ path: "smoke-failure.png" });
    console.error("failed at", page.url());
    throw e;
  } finally {
    await context.close();
  }
}

const button = (page) => page.getByRole("link", { name: "Sign in with Example ID" });
const profile = async (context) => {
  const res = await context.request.get(`${site}/api/profile`);
  return res.ok() ? await res.json() : res.status();
};

// nothing but the two routes is reachable without a session
await withPage(async (page, context) => {
  const status = async (method, path) =>
    (await context.request.fetch(`${site}${path}`, { method, maxRedirects: 0 })).status();
  for (const path of [
    "/api/config",
    "/api/users",
    "/api/profile",
    "/api/oidc",
    "/api/oidc/",
    "/api/oidc/loginx",
    "/api/oidc/login/x",
    "/api/oidc/callback/x",
    "/api/oidc/callback.jpg",
    "/api/oidc/login/../../config",
    "/api/oidc/login%2f..%2f..%2fconfig",
  ]) {
    assert.equal(await status("GET", path), 401, path);
  }
  assert.equal(await status("POST", "/api/oidc/login"), 403);
  assert.equal(await status("GET", "/api/oidc/login"), 303);
  assert.equal(await status("GET", "/api/oidc/callback"), 303);
});

await withPage(async (page, context) => {
  await setClaims({ groups: ["cameras"] });
  await page.goto(`${site}/login`);
  await page.getByLabel("Password").waitFor();
  await button(page).waitFor();
  await page.screenshot({ path: "smoke-login.png" });
  await button(page).click();
  await page.waitForURL(`${site}/`);
  const user = await profile(context);
  assert.equal(user.username, "alice");
  assert.equal(user.role, "viewer");

  const cookies = await context.cookies(`${site}/api/oidc/callback`);
  assert.ok(cookies.some((c) => c.name === "frigate_token" && c.httpOnly));
  assert.ok(!cookies.some((c) => c.name === "frigate_oidc"));

  await context.request.get(`${site}/api/logout`, { maxRedirects: 0 });
  assert.equal(await profile(context), 401);
});

await withPage(async (page, context) => {
  await setClaims({ groups: ["other"] });
  await page.goto(`${site}/login`);
  await button(page).click();
  await page.getByRole("alert").getByText("Your account has no access").waitFor();
  assert.ok(page.url().startsWith(`${site}/login?oidc_error=no_role`), page.url());
  await page.screenshot({ path: "smoke-refused.png" });
  assert.equal(await profile(context), 401);

  // the password login still works, also from here
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill(adminPassword);
  await page.getByRole("button", { name: "Login" }).click();
  await page.waitForURL(`${site}/`);
  assert.equal((await profile(context)).role, "admin");

  const config = await context.request.get(`${site}/api/config`);
  const text = await config.text();
  assert.ok(config.ok() && !text.includes("test secret") && !("oidc" in JSON.parse(text).auth));
});

await browser.close();
console.log("smoke test passed for", site);
