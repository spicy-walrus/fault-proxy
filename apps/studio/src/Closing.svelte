<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { OLDER, SILENT } from "./rules.ts";

  // `quit` in src-tauri/src/main.rs sends this when a fault could still be met, others have one armed, or an edit would be lost.
  let count = $state(0);
  let used = $state(0);
  let editing = $state(false);
  // Armed by others, and by whom.
  let others = $state(0);
  let by = $state<string[]>([]);
  // Of those, how many "Undo all" leaves, as they keep a write from the real API.
  let keeps = $state(0);
  // zesty didn't say what others have armed.
  let unknown = $state(false);
  // What undoing lets out, in the daemon's words.
  let why = $state<string[]>([]);
  // Why no more than that is known.
  let [silent, older] = $state([false, false]);
  let closing = $state(false);
  let dialog: HTMLDialogElement;
  const them = $derived(count === 1 ? "the fault" : "the faults");

  function ask(e: Event) {
    ({ count, used, editing, others, by, keeps, unknown, why, silent, older } = (e as CustomEvent<{ count: number; used: number; editing: boolean; others: number; by: string[]; keeps: number; unknown: boolean; why: string[]; silent: boolean; older: boolean }>).detail);
    dialog.showModal();
  }

  $effect(() => {
    addEventListener("closing", ask);
    return () => removeEventListener("closing", ask);
  });

  function quit(all: boolean) {
    closing = true;
    void invoke("close", { all });
  }
</script>

<dialog bind:this={dialog} aria-labelledby="closing" onclose={() => closing || invoke("stay")}>
  <h2 id="closing">{!count ? (editing ? "Drop your edit?" : "Quit zesty Studio?") : `${count === 1 ? "A fault is" : `${count} faults are`} still waiting`}</h2>
  {#if count}<p>Quitting undoes {count === 1 ? "it" : "them"}, so the app you are testing gets its usual answers again.</p>{/if}
  {#if used}<p>{used === 1 ? "A fault that is used up is still there, and quitting takes it away." : `${used} faults that are used up are still there, and quitting takes them away.`}</p>{/if}
  {#each why as line (line)}<p><strong>{line}</strong></p>{/each}
  {#if silent}<p>{SILENT}</p>{:else if older}<p>{OLDER}</p>{/if}
  {#if editing}<p>What you changed in an answer isn’t armed, and quitting drops it.</p>{/if}
  {#if others}<p>{others === 1 ? "1 fault" : `${others} faults`} of others {others === 1 ? "stays" : "stay"} armed, by {by.join(", ")}. Nothing on the screen shows that then.</p>{/if}
  {#if unknown}<p>zesty didn’t say whether others have a fault armed. If so it stays, and nothing on the screen shows it then.</p>{/if}
  {#if keeps}<p><strong>{keeps === others ? (others === 1 ? "It keeps" : "They keep") : `${keeps} of them ${keeps === 1 ? "keeps" : "keep"}`} a write from the real API, or may, so “Undo all” leaves {keeps === 1 ? "it" : "them"} armed.</strong> Undo {keeps === 1 ? "it" : "them"} in the window first, if that is all right.</p>{/if}
  <form method="dialog">
    <button class="main" type="button" onclick={() => quit(false)} disabled={closing}>{closing ? "Quitting…" : count ? `Undo ${them} and quit` : editing ? "Drop it and quit" : "Quit"}</button>
    {#if others > keeps}<button type="button" onclick={() => quit(true)} disabled={closing}>Undo all and quit</button>{/if}
    <button disabled={closing}>Keep it open</button>
  </form>
</dialog>
