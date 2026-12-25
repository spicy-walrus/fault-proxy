<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { HealthReply } from "../../../adapters/npm/src/contract.ts";
  import Mark from "./Mark.svelte";
  import BadLines from "./BadLines.svelte";
  import Begin from "./Begin.svelte";
  import Closing from "./Closing.svelte";
  import GoesOn from "./GoesOn.svelte";
  import type { Agents } from "./leave.ts";
  import type { Setting } from "./Now.svelte";
  import type { Seen, Ways } from "./now.ts";
  import { badLines, stillBad, type Count, type Place } from "./devices.ts";
  import { and, type Read } from "./reads.ts";
  import { came, dropped, remember, stuck, type Begin as Missing, type Memory, type Pressed } from "./start.ts";
  import Traffic from "./Traffic.svelte";

  // `Daemon` in src-tauri/src/main.rs.
  type Daemon = { address: string } & (
    | ({ state: "connected"; pid: number | null; devices: Place[]; counts: Count[]; agents: Agents[] } & Ways & Pick<HealthReply, "version" | "proxy" | "sessions">)
    | { state: "missing"; begin: Missing }
    | { state: "refused"; secret: boolean }
    | { state: "silent" }
    | ({ state: "old" } & Pick<HealthReply, "version">)
  );

  let daemon = $state.raw<Daemon>();
  // The last one connected to. The requests stay on screen while it is away.
  let known = $state.raw<Extract<Daemon, { state: "connected" }>>();
  let checking = false;
  // The hosts that it read, and what isn't read of them since it was started again.
  let memory = $state.raw<Memory>({ before: [], last: [] });
  const lost = $derived(known && daemon?.state === "connected" ? dropped(memory.before, known.counts) : []);
  // What the start had to say, and what "Read again" didn't do.
  let said = $state("");

  // What can be switched, as the Rust half has it: the menu bar has the same list.
  let settings = $state.raw<Setting[]>([]);
  let seen = $state.raw<Seen | null>();
  const set = async (id: string, on: boolean) => (settings = await invoke<Setting[]>("set", { id, on }));
  // Until 0.5 the page kept it. Off stays off.
  const NO = "no-agents";
  if (localStorage.getItem(NO) !== null) void set("agents", false).then(() => localStorage.removeItem(NO));

  async function check() {
    if (checking) return;
    checking = true;
    try {
      [settings, seen] = await Promise.all([invoke<Setting[]>("settings"), invoke<Seen | null>("look")]);
      const now = await invoke<Daemon>("daemon");
      if (now.state === "connected") {
        memory = remember(memory, known, now, daemon?.state === "missing");
        known = now;
      } else if (now.state === "missing" && daemon?.state === "connected") said = ""; // it was about an earlier start
      daemon = now;
    } finally {
      checking = false;
    }
  }

  // Any session will do: a write there is blocked in all of them then.
  async function readAgain() {
    const left: string[] = [];
    for (const host of lost) {
      const got = await invoke<Read>("read_host", { session: "default", host, stop: false, rev: null }).catch(() => undefined);
      if (got?.state !== "done") left.push(host);
    }
    said = stuck(left);
    await check();
  }

  // zesty was started from the menu bar, and there is something to say (icon.rs).
  window.addEventListener("zesty-began", e => {
    said = came((e as CustomEvent<Pressed>).detail);
    void check();
  });

  check();
  // Sessions come and go, and so does the daemon. Asking this doesn't count as using it.
  setInterval(check, 2000);
</script>

<main>
  {#snippet name()}<h1 aria-label="zesty Studio, beta"><Mark /><span>zesty Studio</span><small>beta</small></h1>{/snippet}
  {#if !known}{@render name()}{/if}
  {#if daemon?.state === "missing"}
    <Begin address={daemon.address} begin={daemon.begin} hosts={[...new Set([...memory.before, ...memory.last])].sort()} refresh={check} {said} told={words => (said = words)} />
  {:else if !known || daemon?.state !== "connected"}
    <div class="card" role="status">
      {#if !daemon || daemon.state === "connected"}
        <p>Looking for zesty…</p>
      {:else if daemon.state === "old"}
        <h2>This zesty is too old for the app</h2>
        <p>Version {daemon.version} at <code>{daemon.address}</code> can’t show requests as they happen. The app needs <code>zesty-fault-proxy</code> 0.4.0 or newer.</p>
      {:else if daemon.state === "silent"}
        <h2>zesty doesn’t answer</h2>
        <p>Something listens at <code>{daemon.address}</code>, and gave no answer. This window goes on asking. If it stays so, zesty hangs, or another program has that port.</p>
      {:else if daemon.secret}
        <h2>Another copy of zesty is running</h2>
        <p>The one at <code>{daemon.address}</code> has its own settings, and another test may be using it.</p>
        <p>To use it too, put its settings folder in <code>FAULT_PROXY_HOME</code>, then open this app or run <code>zesty-fault-proxy</code> from that terminal.</p>
      {:else}
        <h2>Something else is using zesty’s address</h2>
        <p>What answers at <code>{daemon.address}</code> doesn’t look like zesty. Another program may be using that port.</p>
      {/if}
    </div>
  {/if}
  {#if daemon?.state === "connected" && lost.length}
    <div class="strip gone" role="alert">
      <p><strong>zesty was started again and doesn’t read {and(lost)} any more, so a write there may reach the real API.</strong></p>
      <button class="main" onclick={() => void readAgain()}>Read {lost.length > 1 ? "them" : "it"} again</button>
      <button onclick={() => (memory = { ...memory, before: [] })}>Leave it</button>
    </div>
  {/if}
  {#if daemon?.state === "connected" && said}
    <div class="strip" role="status">
      <p class="said">{said}</p>
      <button onclick={() => (said = "")}>All right</button>
    </div>
  {/if}
  <!-- A line goes with its zesty. Another zesty has others. -->
  {#if known && daemon?.state !== "missing"}{#key known.address}<BadLines sessions={known.bad_lines} devices={known.devices} alive={daemon?.state === "connected"} refresh={check} />{/key}{/if}
  <!-- Nothing is armed in a zesty that is gone. -->
  <!-- Once there, always there: it holds the only Undo for what was armed. -->
  {#if known}
    <Traffic sessions={known.sessions} devices={known.devices} counts={daemon?.state === "missing" ? known.counts.map(c => ({ ...c, armed: 0 })) : known.counts} proxy={known.proxy} refresh={check} dropped={lost} {name} version={known.version} {settings} set={(id, on) => void set(id, on)} agentsMay={known.agents} state={daemon?.state} {seen} ways={known} address={known.address} />
  {/if}
</main>
<Closing />
<GoesOn lines={known && daemon?.state !== "missing" ? stillBad(badLines(known.bad_lines, known.devices)) : []} />
<!-- Its one entry is Reload. A field keeps its own, for cut and paste. -->
<svelte:document oncontextmenu={e => (e.target as Element).closest("input") || e.preventDefault()} />

<style>
  :global(body) {
    margin: 0;
    min-height: 100vh;
    box-sizing: border-box;
    border-top: 3px solid var(--brand);
    background: var(--win);
    color: var(--text);
    font: 14px/1.5 Inter, system-ui, sans-serif;
  }
  main {
    display: flex;
    flex-direction: column;
    height: calc(100vh - 3px);
  }
  h1 {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 0;
    font-size: 16px;
  }
  h1 small {
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 1px 7px;
    color: var(--muted);
    font-weight: 500;
    font-size: 12px;
  }
  main > h1 {
    padding: 12px 14px;
  }
  :global(.strip) {
    margin: 0;
    border-top: 1px solid var(--line);
    padding: 8px 14px;
    background: var(--panel);
  }
  :global(.strip:has(> p)) {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
  }
  :global(.strip > p) {
    flex: 1 1 320px;
    margin: 0;
    overflow-wrap: anywhere;
  }
  :global(.strip > p + button) {
    margin: 0;
  }
  :global(.gone) {
    border-left: 4px solid var(--danger);
    background: color-mix(in srgb, var(--danger) 10%, var(--panel));
  }
  .said {
    white-space: pre-line;
  }
  :global(.card) {
    margin: 12px 14px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 16px 20px;
    background: var(--panel);
  }
  :global(h2) {
    margin: 0 0 8px;
    font-size: 16px;
  }
  :global(:is(input, textarea)::placeholder) {
    color: var(--muted);
    opacity: 1;
  }
  :global(p) {
    margin: 0;
  }
  :global(p + p) {
    margin-top: 8px;
  }
  :global(dl) {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 16px;
    margin: 0;
  }
  :global(dt) {
    color: var(--muted);
  }
  :global(dd) {
    margin: 0;
    overflow-wrap: anywhere;
  }
  :global(dd),
  :global(code) {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: 13px;
  }
  :global(code) {
    white-space: nowrap;
  }
  /* Every button: orange rises from below under the pointer, and it gives when pressed. */
  :global(button) {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    isolation: isolate;
    overflow: hidden;
    min-height: 36px;
    border: 1px solid var(--line);
    border-radius: 9px;
    padding: 0 14px;
    background: var(--panel);
    color: var(--text);
    font: 600 14px/1 Inter, system-ui, sans-serif;
    white-space: nowrap;
    cursor: pointer;
    transition: transform 0.16s cubic-bezier(0.3, 1.6, 0.5, 1), border-color 0.16s, color 0.16s;
  }
  :global(button::before) {
    position: absolute;
    z-index: -1;
    right: -10%;
    bottom: -12%;
    left: -10%;
    height: 124%;
    border-radius: 50% 50% 0 0 / 26% 26% 0 0;
    background: var(--brand);
    content: "";
    transform: translateY(102%);
    transition: transform 0.32s cubic-bezier(0.2, 0.8, 0.2, 1);
  }
  :global(button.main) {
    border-color: var(--accent);
    background: var(--accent);
    color: var(--on);
  }
  :global(button.copied) {
    border-color: var(--teal);
    color: var(--text);
  }
  :global(button:not(:disabled):hover) {
    border-color: var(--edge);
    color: var(--ink);
  }
  :global(button:not(:disabled):hover::before) {
    transform: none;
  }
  :global(button:not(:disabled):active) {
    transform: scale(1.03, 0.92);
  }
  :global(button:disabled) {
    opacity: 0.42;
    cursor: not-allowed;
  }
  :global(button.bare) {
    width: 36px;
    padding: 0;
  }
  :global(.icon) {
    flex: none;
    width: 17px;
    height: 17px;
    fill: none;
    stroke: currentColor;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
    transition: transform 0.28s cubic-bezier(0.3, 1.6, 0.5, 1);
  }
  /* Each icon has one small move of its own. */
  :global(button:not(:disabled):hover .i-undo) {
    transform: rotate(-35deg);
  }
  :global(button:not(:disabled):hover :is(.i-again, .i-x)) {
    transform: rotate(90deg);
  }
  :global(button:not(:disabled):hover .i-bolt) {
    transform: translateY(-1px) scale(1.18);
  }
  :global(button:not(:disabled):hover .i-pen) {
    transform: rotate(-12deg) translate(1px, -1px);
  }
  :global(button:not(:disabled):hover .i-copy) {
    transform: translate(1px, -1px);
  }
  :global(button:not(:disabled):hover .i-ticket) {
    transform: rotate(-8deg);
  }
  /* The same for a list to pick from, which can't have a layer of its own. The two small triangles are its arrow. */
  :global(select) {
    appearance: none;
    max-width: 260px;
    min-height: 36px;
    border: 1px solid var(--line);
    border-radius: 9px;
    padding: 0 30px 0 12px;
    background:
      linear-gradient(45deg, transparent 50%, currentColor 50%) right 17px center / 5px 5px no-repeat,
      linear-gradient(-45deg, transparent 50%, currentColor 50%) right 12px center / 5px 5px no-repeat,
      linear-gradient(var(--brand), var(--brand)) bottom / 100% 0 no-repeat,
      var(--panel);
    color: var(--text);
    font: 600 14px Inter, system-ui, sans-serif;
    text-overflow: ellipsis;
    cursor: pointer;
    transition: background-size 0.24s cubic-bezier(0.2, 0.8, 0.2, 1), border-color 0.16s, color 0.16s;
  }
  :global(select:hover) {
    border-color: var(--edge);
    background-size: 5px 5px, 5px 5px, 100% 100%, auto;
    color: var(--ink);
  }
  :global(option) {
    background: var(--panel);
    color: var(--text);
  }
  @media (prefers-reduced-motion: reduce) {
    :global(*),
    :global(*::before) {
      transition: none !important;
    }
    :global(:is(button, .icon, label)) {
      transform: none !important;
    }
  }
  :global(:is(button, select, input):focus-visible) {
    outline: 3px solid var(--edge);
    outline-offset: 2px;
  }
  :global(dialog) {
    max-width: 400px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 20px 24px;
    background: var(--panel);
    color: var(--text);
  }
  :global(dialog::backdrop) {
    background: rgb(0 0 0 / 0.55);
  }
  :global(dialog form) {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 16px;
  }
  :global([role="switch"]) {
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
  :global([role="switch"]::after) {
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
  :global([role="switch"]:checked) {
    border-color: var(--teal);
    background: var(--teal);
  }
  :global([role="switch"]:checked::after) {
    left: 21px;
    background: var(--panel);
  }
  :global([role="switch"]:disabled) {
    opacity: 0.42;
  }
</style>
