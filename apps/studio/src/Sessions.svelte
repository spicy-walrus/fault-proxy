<script lang="ts">
  import { tick, untrack } from "svelte";
  import { met, order, row, type Count, type Place } from "./devices.ts";
  import { astray } from "./help.ts";
  import Icon from "./Icon.svelte";

  interface Props {
    /** The sessions there are now. */
    sessions: string[];
    devices: Place[];
    counts: Count[];
    /** The one on screen. It may have ended. */
    open: string;
    /** There is no room for the names. */
    small: boolean;
    /** The first screen is shown again. */
    connecting: boolean;
    /** Go there, unless the person keeps an edit. */
    onopen: (session: string) => void;
    onconnect: () => void;
    /** Go there, and say what to do for a phone that lost this Mac. */
    onastray: (session: string) => void;
  }
  let { sessions, devices, counts, open, small, connecting, onopen, onconnect, onastray }: Props = $props();

  // Remembered on this Mac. The page works without it.
  const FOLDED = "folded";
  let folded = $state(localStorage.getItem(FOLDED) !== null);
  function fold() {
    folded = !folded;
    if (folded) localStorage.setItem(FOLDED, "1");
    else localStorage.removeItem(FOLDED);
  }
  const strip = $derived(small || folded);
  const lost = $derived(astray(devices));

  const used = $derived(devices.some(d => d.session === "default") || counts.some(c => c.name === "default" && (c.flows > 0 || c.armed > 0 || c.hosts?.length)) || !sessions.some(s => s !== "default"));
  let list = $state.raw<string[]>([]);
  let seen = $state.raw<Record<string, number>>({});
  $effect.pre(() => {
    const [now, first] = [order(untrack(() => list), sessions, open, used), met(untrack(() => seen), counts, open)];
    [list, seen] = [now, first];
  });
  const rows = $derived(list.map(s => row(s, devices, counts, !sessions.includes(s))));
  const fresh = $derived(new Set(counts.filter(c => c.flows > (seen[c.name] ?? c.flows)).map(c => c.name)));

  let box: HTMLElement;
  async function go(session: string | undefined) {
    if (session === undefined) return;
    onopen(session);
    await tick();
    box.querySelector<HTMLElement>("[aria-selected=true]")?.focus();
  }

  function onkeydown(e: KeyboardEvent) {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (e.metaKey || !step) return;
    e.preventDefault();
    void go(list[list.indexOf(open) + step]);
  }
</script>

<!-- ⌘1 to ⌘9, wherever the focus is. -->
<svelte:window onkeydown={e => {
  if (!e.metaKey || e.shiftKey || e.altKey || e.ctrlKey || !/^[1-9]$/.test(e.key) || document.querySelector("dialog[open]")) return;
  e.preventDefault();
  void go(list[Number(e.key) - 1]);
}} />

<nav class={{ icons: strip }} aria-label="Devices">
  <div class="list" role="listbox" aria-label="Devices" tabindex="-1" bind:this={box} {onkeydown}>
    {#each rows as r, i (r.session)}
      <!-- svelte-ignore a11y_click_events_have_key_events (the list takes the keys for every row) -->
      <div
        class="row" role="option" aria-selected={r.session === open} tabindex={r.session === open ? 0 : -1} onclick={() => go(r.session)}
        title="{r.name}{r.name === r.session ? '' : `, session ${r.session}`}{i < 9 ? ` (⌘${i + 1})` : ''}">
        <span class="icon-box"><Icon name={r.icon} />{#if fresh.has(r.session)}<i class="new"></i>{/if}</span>
        <span class="name">{r.name}</span>
        <small>{#if r.bad && !strip}<b>{r.bad}</b>{" · "}{/if}{r.below}</small>
        <span class="side">
          {#if r.bad && strip}<span class="bad" title={r.bad}><Icon name="wait" /><span class="hidden">{r.bad}</span></span>{/if}
          {#if r.armed}<span class="armed" title="{r.armed} {r.armed === 1 ? 'rule waits' : 'rules wait'}"><Icon name="bolt" />{r.armed}<span class="hidden"> waiting</span></span>{/if}
          <i class={{ dot: true, on: r.on }}></i>
          <span class="hidden">{r.on ? "Connected" : ""}{fresh.has(r.session) ? ", new requests" : ""}</span>
        </span>
      </div>
    {/each}
  </div>
  {#if lost && !strip}<p class="lost" role="status">{lost.says} <button onclick={() => onastray(lost.session)}>What to do</button></p>{/if}
  <div class="foot">
    <button class={{ bare: strip }} aria-pressed={connecting} onclick={onconnect} aria-label="Connect a device" title={strip ? "Connect a device" : undefined}><Icon name="plus" />{#if !strip}Connect a device{/if}</button>
    {#if !small}<button class="bare" onclick={fold} aria-expanded={!folded} aria-label={folded ? "Show the names" : "Show icons only"} title={folded ? "Show the names" : "Show icons only"}><Icon name={folded ? "unfold" : "fold"} /></button>{/if}
  </div>
</nav>

<style>
  nav {
    display: flex;
    flex: none;
    width: 240px;
    flex-direction: column;
    box-sizing: border-box;
    min-height: 0;
    border: solid var(--line);
    border-width: 1px 1px 0 0;
    background: var(--side);
  }
  .icons {
    width: 60px;
  }
  .list {
    display: grid;
    flex: 1;
    align-content: start;
    gap: 2px;
    overflow: hidden auto;
    scrollbar-width: thin;
    padding: 8px;
  }
  .row {
    position: relative; /* or the words for a screen reader stretch the page */
    display: grid;
    grid-template-columns: 24px minmax(0, 1fr) auto;
    align-items: center;
    gap: 0 10px;
    min-height: 48px;
    border-radius: 9px;
    padding: 4px 10px;
    font-weight: 600;
    line-height: 1.3;
    cursor: pointer;
  }
  .row:hover {
    background: var(--raise);
  }
  .row[aria-selected="true"] {
    background: var(--sel);
  }
  .row:focus-visible {
    outline: 3px solid var(--edge);
    outline-offset: -2px;
  }
  .icon-box {
    position: relative;
    display: flex;
    grid-row: 1 / 3;
    color: var(--muted);
  }
  .icon-box :global(svg) {
    width: 24px;
    height: 24px;
    stroke-width: 1.8;
  }
  .row[aria-selected="true"] .icon-box {
    color: var(--edge);
  }
  .name,
  small {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  small {
    grid-column: 2;
    color: var(--muted);
    font-weight: 400;
    font-size: 12px;
  }
  small b {
    color: var(--text);
  }
  .side {
    display: flex;
    grid-row: 1 / 3;
    grid-column: 3;
    align-items: center;
    gap: 8px;
  }
  .armed {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    border-radius: 99px;
    padding: 1px 8px 1px 5px;
    background: var(--armed);
    color: var(--ink);
    font-weight: 700;
    font-size: 12px;
  }
  .armed :global(svg) {
    width: 12px;
    height: 12px;
    stroke-width: 2.4;
  }
  .bad :global(svg) {
    display: block;
    width: 12px;
    height: 12px;
  }
  /* Where there is no room for the words. */
  .bad {
    position: absolute;
    bottom: 3px;
    left: 0;
    border: 1px solid var(--edge);
    border-radius: 99px;
    padding: 1px;
    background: var(--panel);
    color: var(--text);
  }
  .dot {
    box-sizing: border-box;
    flex: none;
    width: 9px;
    height: 9px;
    border: 2px solid var(--muted);
    border-radius: 50%;
  }
  .on {
    border-color: var(--teal);
    background: var(--teal);
  }
  .new {
    position: absolute;
    top: -3px;
    left: -4px;
    width: 9px;
    height: 9px;
    border: 2px solid var(--side);
    border-radius: 3px;
    background: var(--accent);
  }
  .icons .row {
    grid-template-columns: 1fr;
    justify-items: center;
    padding: 4px 0;
  }
  .icons :is(.name, small) {
    display: none;
  }
  .icons :is(.icon-box, .side) {
    grid-column: 1;
  }
  .icons .dot {
    position: absolute;
    right: 5px;
    bottom: 7px;
  }
  .icons .armed {
    position: absolute;
    top: 3px;
    right: 0;
    padding: 0 5px 0 2px;
    font-size: 11px;
  }
  .hidden {
    position: absolute;
    overflow: hidden;
    width: 1px;
    height: 1px;
    clip-path: inset(50%);
  }
  /* Right under the devices, not at the foot of a tall window. */
  .list:has(+ .lost) {
    flex: 0 1 auto;
  }
  .lost {
    flex: 1 0 auto;
    margin: 0;
    padding: 10px 14px;
    color: var(--muted);
  }
  .lost button {
    display: block;
    margin-top: 6px;
  }
  .foot {
    display: flex;
    gap: 8px;
    border-top: 1px solid var(--line);
    padding: 8px;
  }
  .foot button:first-child:not(.bare) {
    flex: 1;
    padding: 0 8px;
  }
  .icons .foot {
    flex-direction: column;
    align-items: center;
  }
</style>
