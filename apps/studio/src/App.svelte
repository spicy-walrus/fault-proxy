<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { HealthReply } from "../../../adapters/npm/src/contract.ts";
  import mark from "../../../docs/assets/mark.svg";
  import Closing from "./Closing.svelte";
  import type { Place } from "./devices.ts";
  import Traffic from "./Traffic.svelte";

  // `Daemon` in src-tauri/src/main.rs.
  type Daemon = { address: string } & (
    | ({ state: "connected"; devices: Place[] } & Pick<HealthReply, "version" | "proxy" | "sessions">)
    | { state: "missing" }
    | { state: "refused"; secret: boolean }
    | ({ state: "old" } & Pick<HealthReply, "version">)
  );

  let daemon = $state.raw<Daemon>();
  // The last one connected to. The requests stay on screen while it is away.
  let known = $state.raw<Extract<Daemon, { state: "connected" }>>();
  let checking = false;

  async function check() {
    if (checking) return;
    checking = true;
    try {
      daemon = await invoke<Daemon>("daemon");
      if (daemon.state === "connected") known = daemon;
    } finally {
      checking = false;
    }
  }
  check();
  // Sessions come and go, and so does the daemon. Asking this doesn't count as using it.
  setInterval(check, 2000);
</script>

<main>
  {#snippet name()}<h1><img src={mark} alt="" width="28" height="28" />zesty Studio</h1>{/snippet}
  {#if !known}{@render name()}{/if}
  {#if !known || (daemon?.state !== "connected" && daemon?.state !== "missing")}
    <div class="card" role="status">
      {#if !daemon || daemon.state === "connected"}
        <p>Looking for zesty…</p>
      {:else if daemon.state === "missing"}
        <h2>zesty isn’t running</h2>
        <p>Nothing answers at <code>{daemon.address}</code>. Start it in a terminal: <code>fault-proxy serve</code></p>
      {:else if daemon.state === "old"}
        <h2>This zesty is too old for the app</h2>
        <p>Version {daemon.version} at <code>{daemon.address}</code> can’t show requests as they happen. The app needs <code>fault-proxy</code> 0.4.0 or newer.</p>
      {:else if daemon.secret}
        <h2>Another copy of zesty is running</h2>
        <p>The one at <code>{daemon.address}</code> has its own settings, and another test may be using it.</p>
        <p>To use it too, put its settings folder in <code>FAULT_PROXY_HOME</code>, then open this app or run <code>fault-proxy</code> from that terminal.</p>
      {:else}
        <h2>Something else is using zesty’s address</h2>
        <p>What answers at <code>{daemon.address}</code> doesn’t look like zesty. Another program may be using that port.</p>
      {/if}
    </div>
  {/if}
  <!-- Once there, always there: it holds the only Undo for what was armed. -->
  {#if known}
    <Traffic sessions={known.sessions} devices={known.devices} proxy={known.proxy} refresh={check} {name} />
    <footer>zesty {known.version} · proxy {known.proxy}</footer>
  {/if}
</main>
<Closing />
<!-- Its one entry is Reload. A field keeps its own, for cut and paste. -->
<svelte:document oncontextmenu={e => (e.target as Element).closest("input") || e.preventDefault()} />

<style>
  /* Zest dark and Orange, from docs/design/desktop-app.md. */
  :global(:root) {
    color-scheme: dark;
    --win: #12161c;
    --panel: #171c24;
    --line: #263140;
    --text: #e9eef3;
    --muted: #9faab6;
    --side: #10141a;
    --sel: #1b2531;
    --accent: #fff5d8;
    --on: #182c42;
    --brand: #ff9f1c;
  }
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
  main > h1 {
    padding: 12px 14px;
  }
  .card {
    margin: 12px 14px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 16px 20px;
    background: var(--panel);
  }
  footer {
    border-top: 1px solid var(--line);
    padding: 6px 14px;
    background: var(--side);
    color: var(--muted);
    font-size: 12px;
  }
  :global(h2) {
    margin: 0 0 8px;
    font-size: 16px;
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
  :global(button) {
    min-height: 30px;
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 0 14px;
    background: var(--panel);
    color: var(--text);
    font: 500 13px Inter, system-ui, sans-serif;
  }
  :global(button.main) {
    border-color: var(--accent);
    background: var(--accent);
    color: var(--on);
  }
  :global(button:disabled) {
    opacity: 0.5;
  }
  :global(select) {
    max-width: 260px;
    min-height: 30px;
    font: inherit;
  }
  :global(:is(button, select, input):focus-visible) {
    outline: 3px solid var(--brand);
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
</style>
