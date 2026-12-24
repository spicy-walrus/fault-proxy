import { expect, test } from "@playwright/test";
import { calls, open } from "./half.ts";

const HOST = "api.example.com";

test("the warning that a host isn't read any more stands, however often zesty is looked at", async ({ page }) => {
  await open(page, [HOST]);
  await expect(page.locator("main")).toContainText(`zesty reads ${HOST} now`);
  const looks = await calls(page, "daemon");
  await page.evaluate(() => (window.zesty.hosts = [])); // somebody else took it away
  const warning = page.getByRole("alert").filter({ hasText: `doesn’t read ${HOST} any more, so a write there may reach the real API` });
  await expect(warning).toBeVisible();
  // Three looks later: once it was forgotten with the next one.
  await expect.poll(() => calls(page, "daemon"), { timeout: 15_000 }).toBeGreaterThan(looks + 3);
  await expect(warning).toBeVisible();
  expect(await calls(page, "agents"), "the stream of what agents show is opened once").toBe(1);
  await page.evaluate(() => (window.zesty.address = "127.0.0.1:9999")); // another zesty never read it
  await expect(warning).toBeHidden();
});

test("on a blocked WebSocket the line that allows it comes first, and the cut is told in zesty's words", async ({ page }) => {
  const websocket = { up: 0, down: 0, closed_by: "block" };
  await open(page, [HOST], [{ id: 1, at_ms: 5, method: "WEBSOCKET", host: HOST, port: null, path: "/live", status: 101, outcome: "blocked", rule: null, duration_ms: 9, to_allow: "allow_writes: []", websocket }]);
  await page.locator("[role=row][id^=flow-]").click();
  await expect(page.getByRole("button", { name: "Copy this file" })).toHaveClass(/main/);
  await expect(page.locator("aside")).toContainText(`version: 1\ntargets: ["${HOST}"]\nallow_writes: []`);
  await expect(page.locator("aside")).toContainText("Everything the app sends over this WebSocket is real then, each time, until zesty-fault-proxy session end real.");
  // Escape closes what stands in front, and leaves the request behind it.
  await page.getByRole("button", { name: /Running/ }).click();
  await expect(page.locator("#zesty-now")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#zesty-now")).toBeHidden();
  await expect(page.getByRole("button", { name: "Copy this file" })).toBeVisible();
  // On a small window it covers the list, but not the runs.
  const small = async (is: boolean) => page.setViewportSize({ width: is ? 640 : 1280, height: 720 });
  const requests = page.getByRole("button", { name: "Requests", exact: true });
  await small(true);
  await expect(requests).toBeHidden();
  await small(false);
  await page.getByRole("button", { name: "Runs", exact: true }).click();
  await small(true);
  await expect(requests).toBeVisible();
  await requests.click();
  await small(false);
  await page.getByRole("button", { name: "Cut this next time" }).click();
  await expect(page.getByText("Cut after 3 s, once.")).toBeVisible();
  await expect(page.getByText("nothing is cut. Allow it first.")).toBeVisible();
  await page.getByLabel(`Path on ${HOST}`).fill("live");
  await expect(page.getByText("a path starts with /")).toBeVisible();
  await expect(page.getByRole("button", { name: "Arm it" })).toBeDisabled();
  // What stands there is always of the choice that would be armed.
  await page.getByLabel(`Path on ${HOST}`).fill("/live");
  await expect(page.getByRole("button", { name: "Arm it" })).toBeEnabled();
  await page.evaluate(() => (window.zesty.slow = true));
  await page.getByLabel(`Path on ${HOST}`).fill("/other");
  await expect(page.getByText("Asking zesty…")).toBeVisible();
  await expect(page.getByRole("button", { name: "Arm it" })).toBeDisabled();
});

test("what a start from the menu bar said is in the window, also once zesty runs", async ({ page }) => {
  await open(page, [HOST]);
  await page.evaluate(() => (window.zesty.missing = true));
  await expect(page.getByRole("heading", { name: "zesty isn’t running" })).toBeVisible();
  const tell = () => page.evaluate(() => window.dispatchEvent(new CustomEvent("zesty-began", { detail: { state: "done", said: "port 8899 is taken" } })));
  await tell();
  await expect(page.getByRole("alert").filter({ hasText: "port 8899 is taken" })).toBeVisible();
  await page.evaluate(() => (window.zesty.missing = false));
  await expect(page.getByText("port 8899 is taken")).toBeVisible();
  await page.getByRole("button", { name: "All right" }).click();
  await expect(page.getByText("port 8899 is taken")).toBeHidden();
  // It isn't said again when zesty stops hours later.
  await tell();
  await expect(page.getByText("port 8899 is taken")).toBeVisible();
  await page.evaluate(() => (window.zesty.missing = true));
  await expect(page.getByRole("heading", { name: "zesty isn’t running" })).toBeVisible();
  await expect(page.getByText("port 8899 is taken")).toBeHidden();
});

test("agents may only after a question, and what is let through is news until it was looked at", async ({ page }) => {
  await open(page, [HOST]);
  const now = page.getByRole("button", { name: /Running/ });
  await now.click();
  const line = page.getByRole("dialog", { name: "zesty now" });
  await expect(line).toContainText("Nothing is armed");
  await expect(line).toContainText("This zesty didn’t say whether agents may let writes through or read whole answers.");
  await page.evaluate(() => (window.zesty.agents = [{ id: "allow_writes", on: false }, { id: "read_answers", on: false }]));
  const writes = line.getByRole("switch", { name: "Agents may let writes through" });
  await expect(writes).not.toBeChecked();
  await expect(line).not.toContainText("didn’t say whether agents");

  await writes.click();
  const question = page.getByRole("dialog").filter({ hasText: "Let agents allow writes?" });
  await question.getByRole("button", { name: "Keep it off" }).click();
  expect(await calls(page, "let_agents")).toBe(0);
  await now.click();
  await writes.click();
  await question.getByRole("button", { name: "Let them" }).click();
  await now.click();
  await expect(writes).toBeChecked();
  await expect(line.getByRole("switch", { name: "Agents may read whole answers" })).not.toBeChecked();
  await writes.click(); // off needs no question
  await expect(writes).not.toBeChecked();
  expect(await calls(page, "let_agents")).toBe(2);
  await page.keyboard.press("Escape");

  await page.evaluate(() => (window.zesty.through = ["POST /v1/pay on api.example.com"]));
  const said = page.getByRole("button", { name: /writes let through/ });
  await expect(said).toHaveClass(/fresh/);
  await said.click();
  await expect(line).toContainText("POST /v1/pay on api.example.com, in default, until zesty stops. Allowed by claude-code.");
  await page.keyboard.press("Escape");
  await expect(said).toBeVisible();
  await expect(said).not.toHaveClass(/fresh/);
});
