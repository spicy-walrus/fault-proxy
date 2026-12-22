// Each check has its negative control beside it.
import { type Browser, chromium, expect, test } from "@playwright/test";
import { FaultProxy, type Session } from "../../../adapters/npm/src/index.ts";

const SHOP = "https://shop.example.test";

async function session(name: string, more: object = {}): Promise<Session> {
  const fp = await FaultProxy.connect();
  return fp.createSession(name, { port: 0, document: JSON.stringify({ version: 1, targets: ["shop.example.test"], ...more }) });
}

async function open(browser: Browser, s: Session) {
  const context = await browser.newContext({ proxy: { server: s.proxy! } });
  const page = await context.newPage();
  await page.goto(SHOP);
  return page;
}

const orders = async (page: Awaited<ReturnType<typeof open>>) => (await page.evaluate(() => fetch("/api/orders").then((r) => r.json()))).orders;

test("a request passes through to the real server", async ({ browser }) => {
  const s = await session("pass");
  const page = await open(browser, s);
  await expect(page.locator("#items")).toHaveText("apples, pears");
  expect(await s.flows({ path: "/api/items" })).toMatchObject([{ outcome: "forwarded", status: 200 }]);
  await s.end();
});

test("control: a browser that wasn't told about the CA refuses the page", async () => {
  const s = await session("untrusted");
  const browser = await chromium.launch({ args: [] });
  await expect(open(browser, s)).rejects.toThrow("ERR_CERT_AUTHORITY_INVALID");
  await browser.close();
  await s.end();
});

test("the page shows an injected 503, and verify passes", async ({ browser }) => {
  const s = await session("fault", {
    rules: [{ id: "items-503", match: { path: "/api/items" }, respond: { status: 503 }, limits: { times: 1 } }],
    expect: [{ name: "items asked for once", match: { path: "/api/items" }, count: 1 }],
  });
  const page = await open(browser, s);
  await expect(page.locator("#items")).toHaveText("Could not load items (503)");
  await s.waitForFlow({ rule: "items-503", status: 503 });
  expect((await s.verify()).passed).toBe(true);

  // Control: the fault is used up, so a reload gets the real items, and the second request breaks the expectation.
  await page.reload();
  await expect(page.locator("#items")).toHaveText("apples, pears");
  expect((await s.verify()).passed).toBe(false);
  await s.end();
});

test("a write is blocked, unless the session allows it", async ({ browser }) => {
  const s = await session("write");
  const page = await open(browser, s);
  const before = await orders(page);
  await page.getByRole("button").click();
  await expect(page.locator("#order")).toHaveText("Order: 403");
  expect(await s.flows({ method: "POST" })).toMatchObject([{ outcome: "blocked" }]);
  expect(await orders(page)).toBe(before);
  await s.end();

  // Control: the same click arrives when the session allows it, so the count above can move.
  const allowed = await session("write-allowed", { allow_writes: [{ method: "POST", path: "/api/orders" }] });
  const page2 = await open(browser, allowed);
  await page2.getByRole("button").click();
  await expect(page2.locator("#order")).toHaveText("Order: 201");
  expect(await orders(page2)).toBe(before + 1);
  await allowed.end();
});
