<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { HealthReply } from "../../../adapters/npm/src/contract.ts";
  import mark from "../../../docs/assets/mark.svg";

  // `Daemon` in src-tauri/src/main.rs.
  type Daemon = { address: string } & (
    | ({ state: "connected" } & Pick<HealthReply, "version" | "proxy" | "sessions">)
    | { state: "missing" }
    | { state: "refused"; secret: boolean }
    | ({ state: "old" } & Pick<HealthReply, "version">)
  );

  let daemon = $state.raw<Daemon>();
  let checking = false;

  async function check() {
    if (checking) return;
    checking = true;
    try {
      daemon = await invoke<Daemon>("daemon");
    } finally {
      checking = false;
    }
  }
  check();
</script>

<!-- Coming back from the terminal, where the daemon is started or stopped, looks again. -->
<svelte:window onfocus={check} />

<main>
  <h1><img src={mark} alt="" width="40" height="40" />zesty Studio</h1>
  <div role="status">
    {#if !daemon}
      <p>Looking for zesty…</p>
    {:else if daemon.state === "connected"}
      <h2>Connected to zesty</h2>
      <dl>
        <dt>Version</dt>
        <dd>{daemon.version}</dd>
        <dt>Proxy</dt>
        <dd>{daemon.proxy}</dd>
        <dt>Control</dt>
        <dd>{daemon.address}</dd>
        <dt>Sessions</dt>
        <dd>{daemon.sessions.join(", ")}</dd>
      </dl>
    {:else if daemon.state === "missing"}
      <h2>zesty isn’t running</h2>
      <p>Nothing answers at <code>{daemon.address}</code>. Start it in a terminal: <code>fault-proxy serve</code></p>
    {:else if daemon.state === "old"}
      <h2>This zesty is too old for the app</h2>
      <p>Version {daemon.version} at <code>{daemon.address}</code> can’t show requests as they happen. The app needs a newer <code>fault-proxy</code>.</p>
    {:else if daemon.secret}
      <h2>Another copy of zesty is running</h2>
      <p>The one at <code>{daemon.address}</code> has its own settings, and another test may be using it.</p>
      <p>To use it too, put its settings folder in <code>FAULT_PROXY_HOME</code>, then open this app or run <code>fault-proxy</code> from that terminal.</p>
    {:else}
      <h2>Something else is using zesty’s address</h2>
      <p>What answers at <code>{daemon.address}</code> doesn’t look like zesty. Another program may be using that port.</p>
    {/if}
  </div>
  <button onclick={check}>Check again</button>
</main>

<style>
  /* Zest dark and Orange, from docs/design/desktop-app.md. */
  :global(:root) {
    color-scheme: dark;
    --win: #12161c;
    --panel: #171c24;
    --line: #263140;
    --text: #e9eef3;
    --muted: #9faab6;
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
    padding: 24px;
  }
  h1 {
    display: flex;
    align-items: center;
    gap: 12px;
    margin: 0 0 20px;
    font-size: 20px;
  }
  div {
    margin-bottom: 20px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 16px 20px;
    background: var(--panel);
  }
  h2 {
    margin: 0 0 8px;
    font-size: 16px;
  }
  p {
    margin: 0;
  }
  p + p {
    margin-top: 8px;
  }
  dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 20px;
    margin: 0;
  }
  dt {
    color: var(--muted);
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  dd,
  code {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: 13px;
  }
  code {
    white-space: nowrap;
  }
  button {
    min-height: 34px;
    border: 0;
    border-radius: 8px;
    padding: 0 14px;
    background: var(--accent);
    color: var(--on);
    font: 600 13px Inter, system-ui, sans-serif;
  }
  button:focus-visible {
    outline: 3px solid var(--brand);
    outline-offset: 3px;
  }
</style>
