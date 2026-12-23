<script lang="ts">
  import Icon from "./Icon.svelte";
  import { OLDER, once, type Earlier } from "./rules.ts";

  let { onundo }: { onundo: (id: string) => void } = $props();
  let left = $state.raw<Earlier[]>([]);
  let dialog: HTMLDialogElement;
  // Said once, if it is the same for all.
  const whys = $derived(once(left.map(l => l.why)));
  const it = $derived(left.length === 1 ? "it" : "them");

  /** Ask about what an earlier run left armed. */
  export function ask(found: Earlier[]) {
    if (!found.length) return;
    left = dialog.open ? [...left, ...found] : found;
    if (!dialog.open) dialog.showModal();
  }
</script>

<dialog bind:this={dialog} aria-labelledby="still-armed">
  <h2 id="still-armed">Still armed from last time</h2>
  <p>zesty Studio couldn’t ask when it ended, so it left {it} on.</p>
  {#each left as { id, session, says, why } (id)}
    <p>{says} In the session {session}.{#if whys.length > 1}<br /><strong>{why}</strong>{/if}</p>
  {/each}
  {#if whys.length === 1}<p><strong>{whys[0]}</strong></p>{/if}
  {#if left.some(l => l.older)}<p>{OLDER}</p>{/if}
  <form method="dialog">
    <button class="main">Keep {it}</button>
    <button onclick={() => left.forEach(l => onundo(l.id))}><Icon name="undo" />Undo {it}</button>
  </form>
</dialog>
