import { expect, test, type Page } from "@playwright/test";
import { calls, open } from "./half.ts";
import { GRANTED, HEED, LIFT_SHOWS } from "../../src/line.ts";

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
  // Only a zesty that can make a line bad has this one.
  const lines = line.getByRole("switch", { name: "Agents may make a phone’s line bad" });
  await expect(lines).toHaveCount(0);
  await page.evaluate(() => window.zesty.agents.push({ id: "slow_phones", on: false }));
  await expect(lines).not.toBeChecked();
  await lines.click();
  const phones = page.getByRole("dialog").filter({ hasText: "Let agents make a line bad?" });
  await expect(phones).toContainText("what its other apps send again can arrive twice, such as a payment");
  await phones.getByRole("button", { name: "Keep it off" }).click();
  expect(await calls(page, "let_agents")).toBe(2);

  await page.evaluate(() => (window.zesty.through = ["POST /v1/pay on api.example.com"]));
  const said = page.getByRole("button", { name: /writes let through/ });
  await expect(said).toHaveClass(/fresh/);
  await said.click();
  await expect(line).toContainText("POST /v1/pay on api.example.com, in default, until zesty stops. Allowed by claude-code.");
  await page.keyboard.press("Escape");
  await expect(said).toBeVisible();
  await expect(said).not.toHaveClass(/fresh/);
});

test("an undo that a phone on a bad line holds up says so, and is no question about a write", async ({ page }) => {
  await open(page, [HOST], [{ id: 1, at_ms: 5, method: "GET", host: HOST, port: null, path: "/bills", status: 200, outcome: "forwarded", rule: null, duration_ms: 9 }]);
  await page.evaluate(() => {
    window.zesty.rules = [{ id: "bills", arm: 7, by: "zesty Studio", says: "GET /bills gets a 503.", hits: 0, remaining: 1, spent: false }];
    window.zesty.undo = "busy";
  });
  await page.getByRole("button", { name: /1 armed/ }).click();
  const undo = async () => {
    await page.locator("aside").getByRole("button", { name: "Undo", exact: true }).click();
    await page.getByRole("button", { name: "Undo it" }).click(); // it is another window's
  };
  await undo();
  await expect(page.locator("aside").getByRole("alert")).toContainText("Nothing was changed: a phone whose line is bad on purpose still has something under way.");
  await expect(page.locator("dialog[open]")).toHaveCount(0);
  // One that has no answer for a while: the window says what it waits for, by name once it knows.
  await page.evaluate(() => {
    window.zesty.undo = "never";
    window.zesty.devices = [{ session: "default", names: ["my-iphone"], kind: "wireguard", on: true, seen_ms: 1, read_ms: 1, attached_earlier: false, hung: null, old_address: null, network: { line: "slow", id: 4, left_secs: 9 } }];
  });
  await undo();
  await expect(page.getByRole("status").filter({ hasText: "zesty first finishes what my-iphone began while its line was bad on purpose." })).toBeVisible();
});

test("quitting says what it waits for, and names what is still armed after it", async ({ page }) => {
  await open(page, [HOST]);
  const tell = (event: string, detail: unknown = null) => page.evaluate(([event, detail]) => window.dispatchEvent(new CustomEvent(event as string, { detail })), [event, detail] as const);
  const dialog = page.locator("dialog[open]");
  await tell("closing", { count: 0, used: 0, editing: false, others: 0, by: [], keeps: 0, unknown: false, why: [], silent: false, older: false, lines: [{ id: 4, name: "my-iphone", line: "slow", left_secs: 245, by: "codex", own: false }, { id: 5, name: "galaxy", line: "slow", left_secs: 9, by: "zesty Studio", own: true }] });
  await expect(dialog).toContainText("my-iphone’s line stays slow for 4 min 5 s more, by codex. Nothing on the screen shows that then.");
  await expect(dialog).toContainText("galaxy’s line is still slow. Quitting ends it.");
  await expect(dialog.getByRole("button", { name: "Undo all and quit" })).toBeVisible();
  await tell("closing-waits");
  await expect(dialog).toContainText("zesty first finishes what a phone began while its line was bad on purpose.");
  await page.keyboard.press("Escape");
  await expect(dialog, "it is quitting").toBeVisible();
  const fault = { id: "studio-1", arm: 7, session: "phone", flow: 1, wanted: { host: HOST, method: "GET", path: "/bills", fault: { kind: "error", status: 503 }, once: true } };
  await tell("closing-left", { lines: [], own: [fault], others: 0 });
  await expect(dialog).toContainText("The next GET /bills on api.example.com gets a 503, once.");
  await expect(dialog).toContainText("The next start of zesty Studio shows yours again");
  await dialog.getByRole("button", { name: "Keep it open" }).click();
  await expect.poll(() => calls(page, "stay")).toBe(1);
  await tell("closing-left", { lines: ["lane"], own: [], others: 0 });
  await expect(dialog).toContainText("zesty didn’t say that the line of the phone in lane is over.");
  await expect(dialog).not.toContainText("armed");
  await tell("closing-left", { lines: [], own: [], others: 2 });
  await expect(dialog).toContainText("2 faults of others.");
  await dialog.getByRole("button", { name: "Quit all the same" }).click();
  await expect.poll(() => calls(page, "close")).toBe(1);
});

/** Phones with a bad line, as zesty has them: name, number, line, seconds left. */
const bad = (page: Page, ...phones: [string, number, string, number][]) =>
  page.evaluate(phones => {
    window.zesty.devices = phones.map(([name, id, line, left_secs]) => ({ session: name, names: [name], kind: "wireguard", on: true, seen_ms: 1, read_ms: 1, attached_earlier: false, hung: null, old_address: null, network: { line, id, by: "codex", ...(line !== "ending" && { left_secs }) } }));
    window.zesty.bad_lines = phones.map(([name]) => name);
  }, phones);

test("each bad line is seen over the whole window, counts down, and is ended by its number", async ({ page }) => {
  await open(page, [HOST]);
  await bad(page, ["my-iphone", 4, "slow", 252], ["galaxy", 5, "ending", 0]);
  const strip = (name: string) => page.locator(".strip").filter({ hasText: `${name}’s line` });
  await expect(strip("my-iphone")).toContainText("my-iphone’s line is slow on purpose, switched on by codex. 4 min");
  await expect(strip("galaxy")).toContainText("galaxy’s line is off again.");
  await expect(strip("galaxy").getByRole("button")).toHaveCount(0);
  // Which phone it is stays readable beside its marks.
  await page.evaluate(() => (window.zesty.armed_too = 1));
  const row = page.getByRole("option").filter({ hasText: "slow line" });
  await expect(row).toContainText(/1\s*waiting/);
  expect(await row.locator(".name").evaluate(e => e.scrollWidth <= e.clientWidth), "its name is whole").toBe(true);
  await expect(row.locator("small")).toContainText("slow line · Over Wi-Fi");
  // Somebody else makes the phone's line bad again between the look and the press: the one on the screen is meant.
  const button = page.getByRole("button", { name: "End my-iphone’s bad line" });
  await button.click();
  await expect.poll(() => page.evaluate(() => window.zesty.ended)).toEqual([{ session: "my-iphone", id: 4 }]);
  for (const [why, says] of [["unsure", "zesty didn’t answer, so it may or may not be off."], ["refused", "zesty refused to end it."]] as const) {
    await page.evaluate(why => (window.zesty.not_ended = why), why);
    await button.click();
    await expect(strip("my-iphone").getByRole("alert")).toContainText(says);
  }
  // Closing the window ends no line, and says so.
  await page.evaluate(() => window.dispatchEvent(new CustomEvent("goes-on", { detail: 0 })));
  await expect(page.locator("dialog[open]")).toContainText("The line of my-iphone stays bad until its time is over.");
  await page.getByRole("button", { name: "All right" }).click();
  await bad(page);
  await expect(page.locator(".strip")).toHaveCount(0);
  expect(await calls(page, "cut_short"), "only a lift is asked about, as that names its session").toBe(0);
});

test("without an answer from zesty no line is said to be bad or good, and none counts down", async ({ page }) => {
  await open(page, [HOST]);
  await bad(page, ["my-iphone", 4, "slow", 40]);
  const strip = page.locator(".strip").filter({ hasText: "my-iphone’s line" });
  await expect(strip).toContainText(/ \d\d s left\./);
  const first = await strip.textContent();
  await expect.poll(() => strip.textContent()).not.toBe(first);
  // Its devices gave no answer, but zesty still counts the line.
  await page.evaluate(() => (window.zesty.devices = []));
  await expect(page.locator(".strip").filter({ hasText: "my-iphone’s line is bad on purpose. zesty didn’t say how, or for how long." })).toBeVisible();
  await bad(page, ["my-iphone", 4, "slow", 40]);
  await expect(strip).toContainText("s left.");
  await page.evaluate(() => (window.zesty.silent = true));
  await expect(strip).toContainText("zesty doesn’t answer now, so it isn’t known how it is.");
  await expect(strip).not.toContainText("left");
  await expect(strip.getByRole("button")).toHaveCount(0);
  await page.evaluate(() => { window.zesty.silent = false; window.zesty.missing = true; });
  await expect(strip, "it went with zesty").toHaveCount(0);
});

test("a lift that a change ended early says that it proves nothing", async ({ page }) => {
  await open(page, [HOST]);
  await bad(page, ["my-iphone", 7, "lift", 9]);
  await expect(page.locator(".strip").filter({ hasText: "stopped on purpose, as in a lift" })).toBeVisible();
  await page.evaluate(() => (window.zesty.cut = "ended early after 4 s: a new rule in session b, by codex"));
  await bad(page);
  const said = page.locator(".strip").filter({ hasText: "The lift of my-iphone ended early after 4 s: a new rule in session b, by codex. It doesn’t show how your app bears 10 seconds of nothing." });
  await expect(said).toBeVisible();
  await said.getByRole("button", { name: "All right" }).click();
  await expect(said).toBeHidden();
  const looks = await calls(page, "daemon");
  await expect.poll(() => calls(page, "daemon")).toBeGreaterThan(looks + 1);
  expect(await calls(page, "cut_short"), "once, or its session never expires").toBe(1);
});

test("a phone's line is made bad only after what that means was read", async ({ page }) => {
  await open(page, [HOST]);
  const phone = (kind: string) => page.evaluate(kind => (window.zesty.devices = [{ session: "default", names: ["my-iphone"], kind, on: true, seen_ms: 1, read_ms: 1, attached_earlier: false, hung: null, old_address: null, network: null }]), kind);
  const button = page.getByRole("button", { name: "Bad line…" });
  await phone("simulator");
  await expect(page.getByText("my-iphone").first()).toBeVisible();
  await expect(button, "only a phone in WireGuard has a line of its own").toHaveCount(0);
  await phone("wireguard");
  await button.click();
  const sheet = page.getByRole("complementary", { name: "Make its line bad" });
  await expect(sheet).toContainText("my-iphone has no session of its own");
  await expect(sheet.getByRole("button", { name: "Make it slow" })).toHaveCount(0);
  await page.evaluate(() => (window.zesty.peer = "my-iphone"));
  for (const words of HEED) await expect(sheet).toContainText(words);
  await expect(sheet).not.toContainText(GRANTED);
  await page.evaluate(() => (window.zesty.not_bad = { why: "refused", says: "no phone named my-iphone is served over WireGuard now" }));
  await sheet.getByRole("button", { name: "Make it slow" }).click();
  await expect(sheet.getByRole("alert")).toHaveText("zesty refused this: no phone named my-iphone is served over WireGuard now");
  // Now the session lets a write through: that is told, and only then zesty hears that it was.
  await page.evaluate(() => { window.zesty.through = ["POST /pay on api.example.com"]; window.zesty.not_bad = undefined; });
  await expect(sheet).toContainText(GRANTED);
  await sheet.getByRole("radio", { name: "Stopped, as in a lift" }).check();
  await expect(sheet).toContainText(LIFT_SHOWS);
  await sheet.getByRole("button", { name: "Stop it for 10 s" }).click();
  await expect(sheet).toBeHidden();
  expect(await page.evaluate(() => window.zesty.made)).toEqual([{ session: "default", slowSecs: 300, said: false }, { session: "default", slowSecs: null, said: true }]);
  await button.click();
  await page.evaluate(() => (window.zesty.bad_lines = ["default"]));
  await expect(sheet).toContainText("Its line is bad already.");
  await expect(sheet.getByRole("button", { name: "Make it slow" })).toBeDisabled();
  await page.evaluate(() => (window.zesty.old = true));
  await expect(button, "this zesty can't").toHaveCount(0);
});

test("a request on a bad line has a mark that isn't cut off, and says no more than zesty knows", async ({ page }) => {
  const row = (id: number, outcome: string, more: object) => ({ id, at_ms: id * 1000, host: HOST, port: null, method: "GET", path: `/v1/accounts/1234567/bills/${id}`, status: 200, outcome, rule: null, duration_ms: 900, to: null, reason: null, ...more });
  await page.setViewportSize({ width: 1200, height: 600 });
  await open(page, [HOST], [row(1, "forwarded", {}), row(2, "forwarded", { network: "slow" }), row(3, "throttled-incomplete", { network: "lift", rule: "studio-9" })]);
  const rows = page.getByRole("grid", { name: "Requests" }).getByRole("row");
  await expect(rows.nth(1)).not.toContainText("line");
  await expect(rows.nth(2)).toContainText("slow line");
  await expect(rows.nth(3)).toContainText("line stopped");
  const whole = () => page.locator(".outcome").evaluateAll(all => all.every(e => e.scrollWidth <= e.clientWidth));
  expect(await whole(), "all of it is seen").toBe(true);
  await rows.nth(2).click();
  await expect(page.getByRole("complementary")).toContainText("The phone’s line was slow on purpose meanwhile. That doesn’t say that it made a request slower.");
  expect(await whole(), "also beside a sheet").toBe(true);
  const inside = () => page.getByRole("grid", { name: "Requests" }).evaluate(g => g.scrollWidth <= g.clientWidth);
  expect(await inside(), "and its status beside it").toBe(true);
});

test("a mood is worn and kept at once, by the whole window, and there is a way back", async ({ page }) => {
  await open(page, [HOST]);
  const ground = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await expect.poll(ground).toBe("rgb(18, 22, 28)");
  await page.getByRole("button", { name: "Running" }).click();
  await page.getByRole("button", { name: "Appearance…" }).click();
  const sheet = page.getByRole("complementary", { name: "Appearance" });
  await expect(sheet.getByRole("radio")).toHaveCount(16);
  await expect(sheet.getByRole("button", { name: "Back to" }), "nothing was chosen").toHaveCount(0);
  await sheet.getByRole("radio", { name: "Cream" }).check({ force: true });
  await expect.poll(ground).toBe("rgb(255, 248, 232)");
  await sheet.getByRole("radio", { name: "Lime" }).check({ force: true });
  expect(await page.evaluate(() => window.zesty.look)).toEqual({ mood: "cream", edition: "lime" });
  // A tile is painted as its own mood, whatever is worn.
  expect(await sheet.locator("[data-mood=navy]").evaluate(e => getComputedStyle(e).backgroundColor)).toBe("rgb(19, 40, 64)");
  await sheet.getByRole("button", { name: "Back to Zest dark, Orange" }).click();
  await expect.poll(ground).toBe("rgb(18, 22, 28)");
  expect(await page.evaluate(() => window.zesty.look)).toEqual({ mood: "dark", edition: "orange" });
  await page.evaluate(() => (window.zesty.full = true));
  await sheet.getByRole("radio", { name: "Paper" }).check({ force: true });
  await expect(sheet.getByRole("alert")).toContainText("This couldn’t be kept");
});

test("the window starts in the mood that was kept, before anything is drawn", async ({ page }) => {
  await page.addInitScript(() => {
    new MutationObserver((_, watch) => {
      if (!document.querySelector("main")) return;
      (window as unknown as { first: string }).first = document.documentElement.dataset.mood ?? "none";
      watch.disconnect();
    }).observe(document, { childList: true, subtree: true });
    Object.defineProperty(window, "kept", { value: { mood: "sunset", edition: "lemon" } });
  });
  await open(page, [HOST]);
  await expect(page.locator("main")).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { first: string }).first)).toBe("sunset");
});

test("phones that lost this Mac are named beside the devices, whatever the page shows, and one press says what to do", async ({ page }) => {
  await open(page, [HOST], [{ id: 1, at_ms: 5, method: "GET", host: HOST, port: null, path: "/bills", status: 200, outcome: "passed", rule: null, duration_ms: 9 }]);
  const devices = page.getByRole("navigation", { name: "Devices" });
  await expect(devices.getByRole("option")).toBeVisible();
  await expect(devices).not.toContainText("old address");
  await page.evaluate(() => (window.zesty.devices = [{ session: "default", names: ["my-iphone"], kind: "wireguard", on: false, seen_ms: null, read_ms: null, attached_earlier: false, hung: null, old_address: { was: "192.0.2.51:51820", now: "192.0.2.52:51820" }, network: null }]));
  await expect(devices).toContainText("my-iphone hasn’t connected since zesty started, and may look for this Mac at an old address.");
  await devices.getByRole("button", { name: "What to do" }).click();
  await expect(page.getByText("change only the Endpoint there to 192.0.2.52:51820")).toBeVisible();
});
