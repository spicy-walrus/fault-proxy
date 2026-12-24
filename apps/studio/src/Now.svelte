<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { Count, Place } from "./devices.ts";
  import Icon from "./Icon.svelte";
  import { MAY, cannotSay, leaves, type Agents, unsaid } from "./leave.ts";
  import { forThisMac, line, readsLine, type Seen, type State, type Ways } from "./now.ts";
  import { hostOf, plain } from "./reads.ts";
  import type { Rule } from "./rules.ts";
  import { came, reads, saysHosts, type Pressed } from "./start.ts";

  export interface Setting {
    id: string;
    name: string;
    on: boolean | null;
  }
  interface Props {
    state: State | undefined;
    seen: Seen | null | undefined;
    ways: Ways;
    version: string;
    address: string;
    devices: Place[];
    counts: Count[];
    settings: Setting[];
    /** What an address is read in. */
    session: string;
    /** What went wrong with the last address. */
    told: string;
    onset: (id: string, on: boolean) => void;
    /** What agents may. One that this zesty doesn't have isn't there. */
    agents: Agents[];
    onagents: (id: Agents["id"], on: boolean) => void;
    onread: (host: string) => void;
    onundo: (session: string, rule: Rule) => void;
    /** Ask before zesty is stopped. */
    onask: (lost: string[], then: () => void) => void;
    refresh: () => void;
  }
  let { state: is, seen, ways, version, address, devices, counts, settings, session, told, onset, agents, onagents, onread, onundo, onask, refresh }: Props = $props();

  const SHAPES = { calm: "●", open: "◆", stopped: "○", unknown: "?" } as const;
  const through = $derived(leaves(counts));
  const now = $derived(line(is, seen, ways, devices, through.length > 0));
  // Those that somebody has seen here. Signing in needs such leave too, so it is there all day for some: only what is new has a colour.
  let met = $state.raw(new Set<string>());
  const fresh = $derived(is === "connected" && through.some(l => !met.has(l.key)));
  const alive = $derived(is === "connected");
  let button: HTMLButtonElement;
  let sheet: HTMLDivElement;
  let open = $state(false);
  let at = $state([0, 0]);

  // What is armed in any session. One is asked again only when its rules have changed: to name a session keeps it from expiring, also one that a
  // dead test left. One that didn't answer is named here.
  let armed = $state.raw<{ session: string; rules: Rule[] | undefined }[]>();
  const heard = new Map<string, { key: string; rules: Rule[] }>();
  async function rulesOf(c: Count): Promise<Rule[] | undefined> {
    const key = `${c.rules_rev} ${c.armed}`;
    const was = heard.get(c.name);
    if (was?.key === key && c.rules_rev !== undefined) return was.rules;
    const rules = await invoke<Rule[]>("armed", { session: c.name }).then(all => all.filter(r => !r.spent), why => (why === "ended" ? [] : undefined));
    if (rules) heard.set(c.name, { key, rules });
    return rules;
  }
  $effect(() => {
    if (!open || !alive) return;
    const some = counts.filter(c => c.armed);
    void Promise.all(some.map(async c => ({ session: c.name, rules: await rulesOf(c) }))).then(all => (armed = all));
  });

  let copied = $state(false);
  async function copy() {
    copied = await navigator.clipboard.writeText(forThisMac(ways.proxy)).then(() => true, () => false);
    setTimeout(() => (copied = false), 1400);
  }

  let text = $state("");
  let wrong = $state("");
  function send(e: SubmitEvent) {
    e.preventDefault();
    const host = hostOf(text);
    wrong = plain(text) ? "zesty can read https only. If your app uses https there, give it without http://." : host ? "" : "That is no address. It looks like api.example.com.";
    if (wrong || !host) return;
    onread(host);
    text = "";
  }

  let checking = $state(false);
  let found = $state.raw<{ problem: string; fix: string | null }[] | null>();
  async function checkSetup() {
    [checking, found] = [true, undefined];
    found = await invoke<{ problem: string; fix: string | null }[] | null>("check_setup").catch(() => null);
    checking = false;
  }

  let stopping = $state(false);
  let news = $state("");
  async function stop(seen: string[] | null) {
    [stopping, news] = [true, ""];
    const got = await invoke<{ lost: string[] } | Pressed>("stop", { seen }).catch(() => ({ state: "unsure" }) as const);
    stopping = false;
    if ("lost" in got) return onask(got.lost, () => void stop(got.lost));
    news = got.state === "unsure" ? "It didn’t say whether it has stopped. This window goes on looking." : came(got);
    refresh();
    if (news && !sheet.matches(":popover-open")) sheet.showPopover();
  }

  function toggled(e: ToggleEvent) {
    open = e.newState === "open";
    if (!open) met = new Set(through.map(l => l.key));
    heard.clear();
    if (!open) return void ([armed, found, wrong, news] = [undefined, undefined, "", ""]);
    const box = button.getBoundingClientRect();
    at = [Math.max(14, Math.min(box.left, document.documentElement.clientWidth - 14 - sheet.offsetWidth)), box.bottom + 6];
  }
</script>

<button bind:this={button} class={{ now: true, [now.look]: true, fresh }} popovertarget="zesty-now" title={now.who} aria-expanded={open} disabled={is === "missing"}>
  <span class="shape" aria-hidden="true">{SHAPES[now.look]}</span><span class="word">{now.word}</span>{#if now.who}<span class="who">{now.who}</span>{/if}{#if is !== "missing"}<span class="who" aria-hidden="true">▾</span>{/if}
</button>
<!-- Beside it: what is in a button is its name, and never told as news. -->
<span class="told" role="status">{now.word}</span>

<!-- The menu bar opens it by this id, and puts the focus into the form's input. -->
<div bind:this={sheet} id="zesty-now" popover="auto" role="dialog" aria-label="zesty now" ontoggle={toggled} style:left="{at[0]}px" style:top="{at[1]}px" style:max-height="calc(100vh - {at[1]! + 12}px)">
  <div class="line">
    <div>
      <strong>{alive ? (now.look === "open" ? "zesty runs, open to the network" : "zesty runs") : "zesty doesn’t answer as it should"}</strong>
      {#if now.look === "unknown" && now.who}<p class="danger">{now.who}</p>{/if}
      {#if alive}<p class="quiet">{saysHosts(counts) ? readsLine(reads(counts)) : "zesty didn’t say what it reads"}</p>{/if}
      {#if alive && ways.upstream}<p class="quiet">Goes on through {ways.upstream}</p>{/if}
    </div>
    {#if alive}<button class={{ copied }} onclick={() => void copy()}><Icon name={copied ? "check" : "copy"} />{copied ? "Copied" : forThisMac(ways.proxy)}</button>{/if}
  </div>
  {#if alive}
    <div class="acts"><button disabled={stopping} onclick={() => void stop(null)}>{stopping ? "Stopping…" : "Stop…"}</button></div>
    {#if news}<p class="found" role="alert">{news}</p>{/if}
    {#if through.length || cannotSay(counts)}
      <section aria-label="Let through on purpose">
        {#if through.length}<strong>Let through on purpose</strong>{/if}
        {#each through as l (l.key)}<p>{l.says}</p>{/each}
        {#if through.length}<p class="quiet">A rule that answers such a request comes first. Hosts that zesty doesn’t read pass as well.</p>{/if}
        {#if cannotSay(counts)}<p class="quiet">zesty didn’t say which writes its sessions let through. One before 0.6 can’t.</p>{/if}
      </section>
    {/if}
    <section aria-label="What is armed">
      {#if !counts.length}
        <p role="alert">zesty didn’t say what is armed.</p>
      {:else if !counts.some(c => c.armed)}
        <p class="quiet">Nothing is armed.</p>
      {:else if !armed}
        <p class="quiet">Asking zesty…</p>
      {:else}
        {#each armed as { session: name, rules } (name)}
          {#if !rules}<p role="alert">zesty didn’t say what is armed in {name}.</p>{/if}
          {#each rules ?? [] as rule (rule.arm)}
            <div class="line"><p>{rule.says ?? `The rule ${rule.id}.`} <span class="quiet">{[armed.length > 1 || name !== session ? `in ${name}` : "", rule.by ? `by ${rule.by}` : ""].filter(Boolean).join(", ")}</span></p><button onclick={() => onundo(name, rule)}><Icon name="undo" />Undo</button></div>
          {/each}
        {/each}
      {/if}
    </section>
    <section aria-label="Settings">
      {#each settings as s (s.id)}
        <label class="line"><strong>{s.name}</strong><input type="checkbox" role="switch" checked={s.on === true} disabled={s.on === null} onchange={e => { const box = e.currentTarget, on = box.checked; box.checked = s.on === true; onset(s.id, on); }} /></label>
      {/each}
      {#each agents as a (a.id)}
        <label class="line"><span><strong>{MAY[a.id].name}</strong><br /><span class="quiet small">{a.on ? MAY[a.id].on : MAY[a.id].off}</span></span><input type="checkbox" role="switch" aria-label={MAY[a.id].name} checked={a.on} onchange={e => { const box = e.currentTarget, on = box.checked; box.checked = a.on; onagents(a.id, on); }} /></label>
      {/each}
      {#if unsaid(agents)}<p class="danger">{unsaid(agents)}</p>{/if}
      <form onsubmit={send}>
        <input type="text" bind:value={text} oninput={() => (wrong = "")} placeholder="Read an address: login.example.com" aria-label="Read an address in {session}" aria-invalid={!!wrong} spellcheck="false" autocomplete="off" autocapitalize="off" />
        <button type="submit">Read</button>
      </form>
      {#if wrong || told}<p role="alert">{wrong || told}</p>{/if}
    </section>
  {/if}
  <section>
    <div class="acts">
      <button disabled={checking} onclick={() => void checkSetup()}>{checking ? "Checking…" : "Check my setup"}</button>
    </div>
    <div role="status">
      {#if found === null}<p>The check gave no answer.</p>{:else if found?.length === 0}<p>The check found nothing wrong.</p>{/if}
      {#each found ?? [] as f, i (i)}<p class="found"><strong>{f.problem}</strong>{#if f.fix}<br />{f.fix}{/if}</p>{/each}
    </div>
    <p class="quiet small">zesty {version} at {address}</p>
  </section>
</div>

<style>
  .now {
    flex: 0 1 auto;
    min-width: 0;
    max-width: 100%;
  }
  .now:disabled {
    opacity: 1;
    cursor: default;
  }
  .told {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
  }
  .shape {
    color: var(--teal);
  }
  .open,
  .fresh {
    border-color: var(--brand);
  }
  .fresh .word {
    color: var(--brand);
  }
  .open .shape {
    color: var(--brand);
  }
  :is(.stopped, .unknown) .shape {
    color: #ff7b7b;
  }
  .now:not(:disabled):hover :is(.shape, .who) {
    color: inherit;
  }
  .who {
    overflow: hidden;
    color: var(--muted);
    font-weight: 400;
    text-overflow: ellipsis;
  }
  [popover] {
    inset: auto;
    box-sizing: border-box;
    width: min(480px, calc(100vw - 28px));
    margin: 0;
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 16px 18px;
    overflow-y: auto;
    background: var(--raise);
    box-shadow: 0 20px 60px rgb(0 0 0 / 0.66);
    color: var(--text);
  }
  .line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-height: 44px;
  }
  .line > :first-child {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .line > button {
    flex: none;
  }
  section {
    margin-top: 8px;
    border-top: 1px solid var(--line);
    padding-top: 8px;
  }
  .quiet {
    color: var(--muted);
    font-size: 13px;
  }
  .danger {
    border-left: 3px solid #ff7b7b;
    padding-left: 10px;
  }
  .small {
    margin-top: 10px;
  }
  form,
  .acts {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 4px 0;
  }
  input[type="text"] {
    flex: 1 1 200px;
    min-width: 0;
    min-height: 36px;
    box-sizing: border-box;
    border: 1px solid var(--line);
    border-radius: 9px;
    padding: 0 12px;
    background: var(--side);
    color: var(--text);
    font: 14px Inter, system-ui, sans-serif;
  }
  .found {
    margin-top: 8px;
    border-left: 3px solid var(--brand);
    padding-left: 12px;
    white-space: pre-line;
    user-select: text;
  }
  [role="switch"] {
    appearance: none;
    position: relative;
    flex: none;
    width: 46px;
    height: 28px;
    margin: 0;
    border: 1px solid var(--muted);
    border-radius: 14px;
    background: var(--side);
    cursor: pointer;
  }
  [role="switch"]::after {
    position: absolute;
    top: 3px;
    left: 3px;
    width: 20px;
    height: 20px;
    border-radius: 50%;
    background: var(--muted);
    content: "";
    transition: left 0.16s;
  }
  [role="switch"]:checked {
    border-color: var(--teal);
    background: #1d7f70;
  }
  [role="switch"]:checked::after {
    left: 21px;
    background: #fff;
  }
  [role="switch"]:disabled {
    opacity: 0.42;
  }
</style>
