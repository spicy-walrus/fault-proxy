// zesty-fault-proxy client for TypeScript/JavaScript tests: sessions, rules, waits and verdicts over the control API.
// Zero dependencies. Erasable TypeScript only, so Node runs it as-is.
import { readFileSync } from "node:fs";
import { Agent, request } from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";

import type { CaptureReply, ChangeReply, CreateSession, FailReply, FailRequest, Fault, HealthReply, Flow, FlowExplained, FlowsReply, Match, NetworkReply, Problem, Rule, SessionCreated, SessionEnded, VerifyReply } from "./contract.ts";
export type { ArmedRule, ChangeReply, CreateSession, FailReply, FailRequest, Fault, HealthReply, FlowEvent, Flow, FlowExplained, FlowsReply, MarkReply, Match, NetworkReply, Problem, Rule, RulesReply, SessionCreated, SessionEnded, SessionInfo, SessionReply, SessionsReply, VerifyReply, RunReceipt, SavedRun, RunsReply, DeletedRun, SimulatorDetached, SimulatorReply, Device, DevicesReply, DoctorCheck, DoctorReply } from "./contract.ts";

type InEveryVersion = "version" | "proxy" | "ca_sha256" | "sessions";
export type Health = Pick<HealthReply, InEveryVersion> & Partial<HealthReply>;

export interface ConnectOptions {
  /** Control API address, default $FAULT_PROXY_CONTROL or 127.0.0.1:8790. */
  control?: string;
  /** Bearer secret, default $FAULT_PROXY_SECRET or the control-secret file. */
  secret?: string;
}

export interface SessionOptions {
  /** Save a private, projected run on explicit end. */
  saveRun?: boolean;
  /** Stored as written. Requires saveRun. */
  label?: string;
  /** A proxy port of its own (0 = any free port): isolates a device or browser context behind a shared address. */
  port?: number;
  wireguardPeer?: string;
  source?: string;
  /** Rules document (YAML or JSON text) to start with. */
  document?: string;
  /** Seed for probability limits: a whole number from 0 to Number.MAX_SAFE_INTEGER. */
  seed?: number;
  /** End after this many idle seconds; 0 = never. Default: 1800 for one with only a port, which closes, else never. */
  ttlSecs?: number;
  /** Keep redacted copies of forwarded JSON response bodies (for fixtures and HAR content). */
  captureBodies?: boolean;
  /** Extra keys to redact in captured bodies and in rules read back, added to the defaults. */
  redact?: string[];
  /** Stop the app caching target responses, so every request reaches the rules. */
  noCache?: boolean;
}

/** Flow filters: every one given must match. With `since` (a flow id), the oldest page after it. */
export interface FlowFilter {
  limit?: number;
  host?: string;
  outcome?: string;
  /** A path pattern, as in rules: `{name}` for one segment, `**` for the rest. */
  path?: string;
  method?: string;
  status?: number;
  rule?: string;
  since?: number;
}

export class FaultProxyError extends Error {
  readonly status: number;
  readonly body: unknown;
  constructor(status: number, body: unknown, what: string) {
    const detail = typeof body === "object" && body && "detail" in body ? (body as { detail: unknown }).detail : body;
    super(`zesty-fault-proxy ${what}: ${status} ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);
    this.status = status;
    this.body = body;
  }
}

function configDir(): string {
  return process.env.FAULT_PROXY_HOME || join(homedir(), ".config", "fault-proxy");
}

/** Not `fetch`, and with an agent of its own: this always goes straight to the daemon, whatever proxy Node is told to use. */
const direct = new Agent();

function exchange(url: string, method: string, headers: Record<string, string>, body: string | undefined, signal: AbortSignal): Promise<{ status: number; text: string }> {
  return new Promise((done, fail) => {
    const req = request(url, { method, headers, signal, agent: direct }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (piece: string) => (text += piece));
      res.on("end", () => done({ status: res.statusCode ?? 0, text }));
      res.on("error", fail); // cut off half way
    });
    req.on("error", fail);
    req.end(body);
  });
}

export class FaultProxy {
  readonly base: string;
  readonly #secret: string;

  private constructor(base: string, secret: string) {
    this.base = base;
    this.#secret = secret;
  }

  /** Connect to a running daemon (`zesty-fault-proxy serve`) and check it answers. */
  static async connect(options: ConnectOptions = {}): Promise<FaultProxy> {
    const control = options.control ?? process.env.FAULT_PROXY_CONTROL ?? "127.0.0.1:8790";
    const secret = options.secret ?? process.env.FAULT_PROXY_SECRET ?? readFileSync(join(configDir(), "control-secret"), "utf8").trim();
    const fp = new FaultProxy(`http://${control}`, secret);
    await fp.health();
    return fp;
  }

  /** @internal */
  async call<T = any>(method: string, path: string, body?: unknown, what = `${method} ${path}`): Promise<T> {
    // A daemon that stops answering is given up on, as the CLI does: a wait for its own timeout plus 10 s, else 60 s.
    const [route, query = ""] = path.split("?");
    const fromQuery = new URLSearchParams(query).get("timeout_ms");
    // Only the two wait routes, not a session or rule that happens to be named "wait".
    const isWait = method === "POST" && /^\/v1\/sessions\/[^/]+\/(flows\/)?wait$/.test(route);
    const waitMs = isWait ? Math.min(Number(fromQuery ?? (body as { timeout_ms?: number })?.timeout_ms ?? 5_000), 120_000) : undefined;
    const limitMs = waitMs === undefined ? 60_000 : waitMs + 10_000;
    const limit = AbortSignal.timeout(limitMs); // for the reply's body too
    const headers = { Authorization: `Bearer ${this.#secret}`, "Armed-By": "npm", ...(body === undefined ? {} : { "Content-Type": "application/json" }) };
    let status: number;
    let text: string;
    try {
      ({ status, text } = await exchange(this.base + path, method, headers, body === undefined || typeof body === "string" ? body : JSON.stringify(body), limit));
    } catch (e) {
      if (limit.aborted) {
        throw new FaultProxyError(0, `no reply within ${limitMs / 1000}s: the outcome is unknown${method === "DELETE" ? " (the session may or may not have ended)" : ""}`, what);
      }
      throw e;
    }
    const parsed = text ? JSON.parse(text) : undefined;
    if (status < 200 || status > 299) throw new FaultProxyError(status, parsed, what);
    return parsed as T;
  }

  /** An older daemon leaves out the optional fields: read a missing one as unknown, not idle. */
  health(): Promise<Health> {
    return this.call("GET", "/v1/health");
  }

  /** Create a session. With `port`, point the device or browser context at `session.proxy`. */
  async createSession(name: string, options: SessionOptions = {}): Promise<Session> {
    // JSON turns NaN into null, which the daemon reads as "no seed given".
    if (options.seed !== undefined && !(Number.isSafeInteger(options.seed) && options.seed >= 0))
      throw new RangeError(`seed must be a whole number from 0 to ${Number.MAX_SAFE_INTEGER}, got ${options.seed}`);
    if (options.saveRun && !(await this.health()).features?.includes("saved_runs_v1"))
      throw new FaultProxyError(200, "daemon does not support saved runs", "create session");
    const created = await this.call<SessionCreated>(
      "POST",
      "/v1/sessions",
      {
        name,
        client: { port: options.port, wireguard_peer: options.wireguardPeer, source: options.source },
        save_run: options.saveRun,
        label: options.label,
        seed: options.seed,
        document: options.document,
        ttl_secs: options.ttlSecs,
        capture_bodies: options.captureBodies,
        redact: options.redact,
        no_cache: options.noCache,
      } satisfies CreateSession,
      `create session ${name}`,
    );
    return new Session(this, name, created.port ?? undefined, created.run_id, created.warnings);
  }

  /** An existing session (`default`, or one a runner created for this lane), with its own port if it has one. */
  async session(name: string): Promise<Session> {
    const s = await this.call<{ client?: { port?: number | null } }>("GET", `/v1/sessions/${encodeURIComponent(name)}`, undefined, `session ${name}`);
    return new Session(this, name, s.client?.port ?? undefined);
  }
}

/** A rule id as the daemon checks it: "." or ".." in a URL would be read as the rules list, or the session itself. */
const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** What holds once a rule is undone, in the daemon's words. Neither: nothing was undone, or the daemon is older than 0.5. */
export interface Undone {
  /** A warning: a write may reach the real API from now on. */
  note?: string;
  /** No write to the session's targets gets out. */
  now?: string;
}
/** How `session.warnings` begins for a lift that was over too early to show anything. */
const CUT_SHORT = "The lift was cut short, so it shows less than it should: ";
const said = ({ note, now }: Undone): Undone => ({ ...(note && { note }), ...(now && { now }) });

type EndResult = Omit<SessionEnded, "har"> & {
  har?: { log: { entries: unknown[]; _shared?: boolean } };
  harError?: string;
};

export class Session {
  readonly name: string;
  /** This session's own proxy port, when it has one. */
  readonly port: number | undefined;
  readonly runId?: string;
  /** What the daemon said about its document and the rules armed one by one, such as one that will never be served, and why. */
  readonly warnings: string[];
  readonly #fp: FaultProxy;
  /**
   * Rules armed through this object (and not disarmed since), with each one's arming token: `disarmOwned` removes
   * exactly those armings, so a rule someone else re-armed under the same id is left alone.
   */
  readonly #owned = new Map<string, number | undefined>();
  /** The bad lines switched on through this object, by their numbers. */
  readonly #lines = new Set<number>();
  /** Calls that arm something or switch it on, until they are answered. */
  readonly #calls = new Set<Promise<unknown>>();

  /** @internal */
  constructor(fp: FaultProxy, name: string, port: number | undefined, runId?: string, warnings: string[] = []) {
    this.runId = runId;
    this.warnings = warnings;
    this.#fp = fp;
    this.name = name;
    this.port = port;
  }

  /** `http://127.0.0.1:<port>` for a browser context or emulator, when the session has its own port. */
  get proxy(): string | undefined {
    return this.port === undefined ? undefined : `http://127.0.0.1:${this.port}`;
  }

  #path(rest = ""): string {
    return `/v1/sessions/${encodeURIComponent(this.name)}${rest}`;
  }

  /** A test that ran out of time waits no more for its call, but what the call does would stay: tidying up waits for it. */
  #remember<T>(call: Promise<T>): Promise<T> {
    this.#calls.add(call);
    const over = () => void this.#calls.delete(call);
    call.then(over, over);
    return call;
  }

  /** Arm one rule (first by default); returns its id, to disarm. */
  arm(rule: Rule, position?: "first" | "last"): Promise<string> {
    return this.#remember((async () => {
      const q = position ? `?position=${position}` : "";
      const r = await this.#fp.call<{ id: string; arm?: number; warnings?: string[] }>("POST", this.#path(`/rules${q}`), rule, "arm");
      this.#owned.set(r.id, r.arm);
      this.warnings.push(...(r.warnings ?? []));
      return r.id;
    })());
  }

  /**
   * How the line of the session's phone is now. With `slow` (1.6 Mbit/s down, 0.75 up, 150 ms there and back) or `lift` (nothing passes for
   * 10 seconds) it is made bad, for the whole phone. It ends by itself; `slow` after `forSecs`, 600 without it.
   *
   * Use a phone that nobody uses for anything else meanwhile: what its other apps send again can arrive twice, such as a payment, also on
   * hosts that no session reads. Leave its WireGuard on and its mobile data off.
   *
   * Arm first, the line last: every change in the daemon, also another worker's new session, waits for what the line holds and
   * ends a lift early. That is then in `warnings`, once the line is switched off or tidied up.
   *
   * Only a session with a phone of its own over WireGuard can have one: a lane, or `createSession(name, { wireguardPeer })`, which
   * you end yourself. The session that `faultProxyFixtures` makes has none.
   */
  network(line?: "slow" | "lift", options: { forSecs?: number } = {}): Promise<NetworkReply> {
    if (!line) return this.#fp.call("GET", this.#path("/network"), undefined, "network");
    return this.#remember((async () => {
      if (!(await this.#fp.health()).features?.includes("network")) throw new FaultProxyError(200, "the daemon is older than this client and knows no bad line", `network ${line}`);
      const on = await this.#fp.call<NetworkReply>("POST", this.#path("/network"), { line, for_secs: options.forSecs }, `network ${line}`);
      this.#lines.add(on.id!);
      this.warnings.push(...(on.warnings ?? []));
      return on;
    })());
  }

  /**
   * Ends the bad line that was switched on through this object, and nobody else's. It takes up to 15 seconds, as what the phone had begun
   * is judged first. Gives how the line is now, which may be another's; undefined when there was nothing to end.
   */
  async networkOff(): Promise<NetworkReply | undefined> {
    await Promise.allSettled([...this.#calls]);
    let now: NetworkReply | undefined;
    for (const id of [...this.#lines]) {
      now = await this.#fp.call<NetworkReply>("DELETE", this.#path(`/network?id=${id}`), undefined, "network off").catch((e) => {
        if (e instanceof FaultProxyError && e.status === 404) return undefined; // the session has ended, and its line with it
        throw e;
      });
      this.#lines.delete(id);
      if (now?.ended_early) this.warnings.push(CUT_SHORT + now.ended_early);
    }
    return now;
  }

  /**
   * Disarm every rule armed through this object, and end its bad line first: in a shared lane, a test's own and nobody else's. Gives what
   * the daemon said of the last rule. Each is tried, whatever became of the others.
   */
  async disarmOwned(): Promise<Undone> {
    let undone: Undone = {};
    const unsafe: string[] = [];
    const failed: unknown[] = [];
    await this.networkOff().catch((e) => failed.push(e)); // waits for the calls under way too
    for (const [id, arm] of [...this.#owned]) {
      // Only ever this arming: without a token (an older daemon), removing by id could take a rule someone else
      // re-armed since, so it is refused, never guessed.
      if (!RULE_ID.test(id) || !(Number.isSafeInteger(arm) && (arm as number) > 0)) {
        unsafe.push(id);
        this.#owned.delete(id);
        continue;
      }
      try {
        undone = said(await this.#fp.call<Undone>("DELETE", this.#path(`/rules/${encodeURIComponent(id)}?arm=${arm}`)));
      } catch (e) {
        // Already gone (or re-armed) is fine.
        if (!(e instanceof FaultProxyError && e.status === 404)) {
          failed.push(e);
          // A phone's line holds something, or the daemon doesn't answer at all: each of the others would wait for the same.
          if (e instanceof FaultProxyError && (e.status === 0 || (e.body as Problem | undefined)?.busy)) break;
          continue;
        }
      }
      if (this.#owned.get(id) === arm) this.#owned.delete(id); // re-armed by this object meanwhile: that one stays owned
    }
    if (unsafe.length) {
      failed.push(new FaultProxyError(0, `not removed, as the daemon gave no arming token (is it older than this client?): ${unsafe.join(", ")}`, "disarm owned"));
    }
    const left = [...this.#owned.keys()];
    // One error names one rule at most.
    if (failed.length > 1 || (failed.length && left.length > 1)) throw new AggregateError(failed, `tidying up failed: ${failed.map((e) => (e as Error).message).join("; ")}. Still armed: ${left.join(", ") || "nothing of ours"}`);
    if (failed.length) throw failed[0];
    return undone;
  }

  /** Arm a whole rules document (YAML or JSON text): its rules and expectations. */
  armDocument(document: string): Promise<{ armed: string[]; warnings: string[] }> {
    return this.#remember((async () => {
      const r = await this.#fp.call<{ armed: string[]; arms?: (number | null)[]; warnings?: string[] }>("POST", this.#path("/scenarios"), document, "arm document");
      r.armed.forEach((id, i) => this.#owned.set(id, r.arms?.[i] ?? undefined));
      return { armed: r.armed, warnings: r.warnings ?? [] };
    })());
  }

  /** Disarm one rule. `note` warns when a write may reach the real API from now on. */
  async disarm(id: string): Promise<Undone> {
    // As the daemon checks ids: "." or ".." in a URL would be read as the rules list, or the session itself.
    if (!RULE_ID.test(id)) throw new FaultProxyError(0, `${JSON.stringify(id)} is not a rule id`, "disarm");
    const undone = said(await this.#fp.call<Undone>("DELETE", this.#path(`/rules/${encodeURIComponent(id)}`)));
    this.#owned.delete(id);
    return undone;
  }

  /** Disarm every rule of the session, whoever armed it. Rules only: a bad line goes on (`networkOff`). */
  async disarmAll(): Promise<Undone> {
    const undone = said(await this.#fp.call<Undone>("DELETE", this.#path("/rules")));
    this.#owned.clear(); // nothing of ours is left: a later disarmOwned must not touch whoever arms those ids next
    return undone;
  }

  /** Block until `count` requests match (throws on timeout). Use it to sync with the app before checking the UI. */
  async wait(match: Match, options: { count?: number; timeoutMs?: number } = {}): Promise<number> {
    const body = { match, count: options.count ?? 1, timeout_ms: options.timeoutMs ?? 30_000 };
    return (await this.#fp.call<{ matched: number }>("POST", this.#path("/wait"), body, "wait")).matched;
  }

  async expect(expectations: Record<string, unknown>[]): Promise<void> {
    await this.#fp.call("POST", this.#path("/expect"), expectations, "expect");
  }

  /**
   * Check the expectations now. `passed` is null when there are none: nothing was checked. `requests` is how many requests the
   * session has seen (missing from an older daemon): with 0, a `count: 0` passes though the app may never have used the proxy.
   */
  async verify(): Promise<Omit<VerifyReply, "requests"> & Partial<Pick<VerifyReply, "requests">>> {
    const r = await this.#fp.call<VerifyReply>("POST", this.#path("/verify"), undefined, "verify");
    return r.expectations.length ? r : { ...r, passed: null }; // an older daemon calls none a pass
  }

  summary(): Promise<{ flows: { by_outcome: Record<string, number>; by_rule: Record<string, number>; total: number }; rules: unknown[]; unchecked?: string }> {
    return this.#fp.call("GET", this.#path("/summary"));
  }

  async flows(filter: FlowFilter = {}): Promise<Flow[]> {
    const q = new URLSearchParams(Object.entries(filter).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]));
    return (await this.#fp.call<FlowsReply>("GET", this.#path(`/flows?${q}`))).flows;
  }

  /**
   * What the rules armed now would do with the request of flow `id`. Nothing is sent, counted or recorded. `result`
   * contains "can't tell" when it depends on something that is not kept, such as a sign-in header's value.
   */
  explain(id: number): Promise<FlowExplained> {
    return this.#fp.call("GET", this.#path(`/flows/${id}/explain`), undefined, "explain");
  }

  /**
   * Keep this session's JSON answers from now on (redacted, the last 50), or stop and drop the kept ones. Gives a `turn` when
   * turned on: give it back when turning it off, and they are kept while somebody else still wants them. Without it they stop for all.
   */
  async captureBodies(on: boolean, turn?: number): Promise<number | undefined> {
    return (await this.#fp.call<CaptureReply>("POST", this.#path("/capture"), { on, turn }, "capture bodies")).turn;
  }

  /**
   * One fault from a few words: `fail("error", { method: "GET", path: "/v1/bills", status: 503 })`, `fail("payment", { path: "/v1/payments" })`,
   * `fail("login")`. The reply's `note` says what will happen, and `id` and `outcome` are what to wait for:
   * `waitForFlow({ rule: made.id, outcome: made.outcome })`. A read fails once; a write, or the whole host, until `disarm(made.id)`, as the next try would be
   * real. A missing value is an error, never a guess.
   */
  fail(what: Fault, options: Omit<FailRequest, "what" | "guess"> = {}): Promise<FailReply> {
    return this.#remember((async () => {
      const made = await this.#fp.call<FailReply>("POST", this.#path("/fail"), { ...options, what }, "fail");
      if (made.id) this.#owned.set(made.id, made.arm);
      return made;
    })());
  }

  /**
   * Give the app a changed answer to its next request like flow `id`: `body` is an edited copy of the kept one, `status` works
   * without a copy. Values hidden in the copy and left alone stay real. A write is answered with this and not sent; changed to
   * an error, it stays so until disarmed (`until_undone`), as an app may retry.
   * With an `id` of your own, no other change for the same request replaces it: that one is refused (409), and so is yours
   * if one with another id is there. With `arm: false`, only returns a rule to keep.
   */
  changeAnswer(id: number, change: { body?: unknown; status?: number; id?: string; arm?: boolean }): Promise<ChangeReply> {
    return this.#remember((async () => {
      const made = await this.#fp.call<ChangeReply>("POST", this.#path(`/flows/${id}/change`), change, "change answer");
      if (made.id) this.#owned.set(made.id, made.arm);
      return made;
    })());
  }

  /**
   * Wait until flows with a final outcome match `filter` (rule, status, outcome, path, method): proof the fault was
   * served by the rule you meant, or that the retry was forwarded. Counts from the last arm or reset. Returns ids.
   */
  async waitForFlow(filter: Omit<FlowFilter, "limit"> & { after?: number }, options: { count?: number; timeoutMs?: number } = {}): Promise<number[]> {
    const q = new URLSearchParams(Object.entries(filter).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]));
    q.set("count", String(options.count ?? 1));
    q.set("timeout_ms", String(options.timeoutMs ?? 30_000));
    return (await this.#fp.call<{ flows: number[] }>("POST", this.#path(`/flows/wait?${q}`), undefined, "wait for flow")).flows;
  }

  /**
   * A mark in the session's time: take it right before the action you're checking, then
   * `waitForFlow({ after: mark, ... })` counts only requests that started after it (a background request already
   * in flight can't stand in for it, however late it finishes).
   */
  async mark(): Promise<number> {
    return (await this.#fp.call<{ mark: number }>("POST", this.#path("/mark"), undefined, "mark")).mark;
  }

  async reset(): Promise<void> {
    await this.#fp.call("POST", this.#path("/reset"));
  }

  /**
   * The session's flows as a HAR 1.2 document (redacted; captured bodies only). With `share: true`, a HAR the daemon
   * did not make share-safe (a daemon older than this client ignores `share`) is refused with an error.
   */
  async har(options: { share?: boolean } = {}): Promise<{ log: { entries: unknown[] } }> {
    const har = await this.#fp.call<{ log: { entries: unknown[]; _shared?: boolean } }>("GET", this.#path(options.share ? "/har?share=1" : "/har"));
    if (options.share && har?.log?._shared !== true) {
      throw new FaultProxyError(200, "the daemon ignored share (is it older than this client?)", "har");
    }
    return har;
  }

  /**
   * End the session; returns its final summary and expectation results. Its port closes. With `{ har: true }` the
   * result also holds `har`, built in the same step from the same flow log as the summary (the HAR holds the request
   * flows still in the log, the newest 10,000; the summary counts every flow and connection); `share: true` makes it
   * share-safe (id-like path segments as `{id}`, no bodies). A HAR the daemon did not make share-safe is dropped
   * from the result, with `harError` saying why (the session has ended either way).
   */
  async end(options: { har?: boolean; share?: boolean } = {}): Promise<EndResult> {
    if (options.har && options.share) {
      // Checked before ending: an older daemon would end the session and hand back a full HAR.
      const health = await this.#fp.call<{ features?: string[] }>("GET", "/v1/health");
      if (!health.features?.includes("har_share")) throw new FaultProxyError(200, "this daemon can't make a share-safe HAR (it is older than this client); the session was not ended", "end");
    }
    // Ending only waits for what a phone on a bad line had begun, and is refused if that never comes. Switching off closes it.
    await this.networkOff().catch(() => undefined); // if that fails, ending says why
    const query = new URLSearchParams();
    if (options.har) query.set("har", "1");
    if (options.har && options.share) query.set("share", "1");
    if (this.runId) query.set("run_id", this.runId);
    const result = await this.#fp.call<EndResult>("DELETE", this.#path(query.size ? "?" + query : ""));
    if (options.har && options.share && result.har?.log?._shared !== true) {
      delete result.har;
      result.harError = "the daemon ignored share (is it older than this client?)";
    }
    return result;
  }
}

/**
 * Fixtures for Playwright-style runners (`test.extend(faultProxyFixtures)`): `faultSession` is the lane's session
 * when the runner set FAULT_PROXY_SESSION, otherwise a fresh per-test session on its own port, ended after the test.
 * Point the browser context at `faultSession.proxy` (Playwright `use: { proxy: { server } }`).
 *
 * A fresh session's expectations are checked when it ends: an unmet one fails the test (after the test's own
 * failure, if it had one). A lane's session is shared by the lane's tests, so it is not ended or verified here
 * (whoever created the lane does that when it ends); only the rules the test armed are removed after it.
 */
export const faultProxyFixtures = {
  faultSession: async ({}: object, use: (s: Session) => Promise<void>, testInfo: { testId: string; annotations?: { type: string; description?: string }[] }) => {
    const fp = await FaultProxy.connect();
    const lane = process.env.FAULT_PROXY_SESSION;
    if (lane) {
      // A shared lane: the test's own rules are removed after it (so the next test can arm the same ids); the
      // lane is ended and verified by whoever created it, not here.
      const session = await fp.session(lane);
      let failed = false;
      let failure: unknown;
      try {
        await use(session);
      } catch (e) {
        [failed, failure] = [true, e];
      }
      try {
        await session.disarmOwned();
      } catch (e) {
        if (failed) throw new AggregateError([failure, e], "the test failed, and removing its rules from the lane failed too");
        throw e;
      } finally {
        // It passes all the same, and the report has to say so.
        for (const w of session.warnings) if (w.startsWith(CUT_SHORT)) testInfo.annotations?.push({ type: "zesty-fault-proxy", description: w });
      }
      if (failed) throw failure;
      return;
    }
    // The end is by chance: the same test may run twice at once, or again while a killed run's session is still there.
    const name = `test-${testInfo.testId}`.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 60);
    const session = await fp.createSession(`${name}-${crypto.randomUUID().slice(0, 8)}`, { port: 0 });
    // The test's own failure comes first: a failed end (daemon gone, say) never replaces it. (A flag, not the
    // value: a test may reject with undefined.)
    let failed = false;
    let failure: unknown;
    try {
      await use(session);
    } catch (e) {
      [failed, failure] = [true, e];
    }
    let ended: Awaited<ReturnType<Session["end"]>>;
    try {
      ended = await session.end();
    } catch (e) {
      // Both failed: keep both, the test's own first.
      if (failed) throw new AggregateError([failure, e], "the test failed, and ending its zesty-fault-proxy session failed too");
      throw e;
    }
    // A pass says nothing of these: the report does.
    if (ended.unchecked) testInfo.annotations?.push({ type: "zesty-fault-proxy", description: ended.unchecked });
    if (failed) throw failure;
    const unmet = ended.expectations.filter((e) => !e.passed) as { name?: string; count?: number }[];
    if (unmet.length) {
      throw new FaultProxyError(200, `unmet expectations: ${unmet.map((e) => `${e.name} (seen ${e.count})`).join(", ")}`, `session ${session.name}`);
    }
  },
};
