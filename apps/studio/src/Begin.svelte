<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import Icon from "./Icon.svelte";
  import { before, came, notUsed, typed, type Begin, type Pressed } from "./start.ts";

  /** `hosts`: what was read when zesty was last seen. `said`: what came of the button here or in the menu bar. `told` keeps it, for after this card too. */
  let { address, begin, hosts, refresh, said, told }: { address: string; begin: Begin; hosts: string[]; refresh: () => void; said: string; told: (said: string) => void } = $props();

  let busy = $state(false);
  let news = $state("");

  async function start() {
    [busy, news] = [true, ""];
    told("");
    told(came(await invoke<Pressed>("start", { hosts }).catch(() => ({ state: "unsure" }) as const)));
    busy = false;
    refresh();
  }

  async function useOther() {
    const turned = await invoke<"yes" | "refused" | "silent">("use_other").catch(() => "silent" as const);
    if (turned === "yes") refresh();
    else news = notUsed(turned, begin.another!);
  }
</script>

<div class="card" role="status">
  <h2>zesty isn’t running</h2>
  <p>Nothing answers at <code>{address}</code>.</p>
  {#if begin.simulator}<p><strong>The iOS Simulator may go straight to the real API,</strong> also after the start: attach it again then.</p>{/if}
  {#if begin.program}
    <p>{before(hosts)}</p>
    <p><button class="main" disabled={busy} onclick={() => void start()}><Icon name="bolt" />{busy ? "Starting…" : "Start zesty"}</button></p>
    <p class="quiet">It goes on in the background when you close this window. Or in a terminal: <code>{typed(begin.command, hosts)}</code></p>
    {#if begin.phones}<p class="quiet">Your phones have no internet until it runs with WireGuard. For them, start it in a terminal instead: <code>{typed(begin.command, hosts, true)}</code></p>{/if}
  {:else if begin.named}
    <p><code>FAULT_PROXY_BIN</code> names <code>{begin.named}</code>, and there is no program that can be run.</p>
  {:else}
    <p><code>zesty-fault-proxy</code> isn’t installed, or not where this app looks. Install it in a terminal: <code>brew install spicy-walrus/tap/zesty-fault-proxy</code></p>
  {/if}
  {#if begin.another}<p>Another zesty runs at <code>{begin.another}</code>. <button disabled={busy} onclick={() => void useOther()}>Use that one</button></p>{/if}
  {#if news || said}<p role="alert" class="news">{news || said}</p>{/if}
</div>

<style>
  code {
    white-space: normal;
    overflow-wrap: anywhere;
    user-select: text;
  }
  .quiet {
    color: var(--muted);
  }
  .quiet code {
    color: var(--text);
  }
  .news {
    border-left: 4px solid var(--danger);
    padding-left: 12px;
    white-space: pre-line;
  }
</style>
