<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { OLDER, SILENT } from "./rules.ts";

  // `on_close` in src-tauri/src/main.rs sends this when a fault could still be met, or an edit would be lost.
  let count = $state(0);
  let used = $state(0);
  let editing = $state(false);
  // What undoing lets out, in the daemon's words.
  let why = $state<string[]>([]);
  // Why no more than that is known.
  let [silent, older] = $state([false, false]);
  let closing = $state(false);
  let dialog: HTMLDialogElement;
  const them = $derived(count === 1 ? "the fault" : "the faults");

  function ask(e: Event) {
    ({ count, used, editing, why, silent, older } = (e as CustomEvent<{ count: number; used: number; editing: boolean; why: string[]; silent: boolean; older: boolean }>).detail);
    dialog.showModal();
  }

  $effect(() => {
    addEventListener("closing", ask);
    return () => removeEventListener("closing", ask);
  });

  function undo() {
    closing = true;
    void invoke("close");
  }
</script>

<dialog bind:this={dialog} aria-labelledby="closing" onclose={() => closing || invoke("stay")}>
  <h2 id="closing">{!count ? (editing ? "Drop your edit?" : "Close zesty Studio?") : `${count === 1 ? "A fault is" : `${count} faults are`} still waiting`}</h2>
  {#if count}<p>Closing undoes {count === 1 ? "it" : "them"}, so the app you are testing gets its usual answers again.</p>{/if}
  {#if used}<p>{used === 1 ? "A fault that is used up is still there, and closing takes it away." : `${used} faults that are used up are still there, and closing takes them away.`}</p>{/if}
  {#each why as line (line)}<p><strong>{line}</strong></p>{/each}
  {#if silent}<p>{SILENT}</p>{:else if older}<p>{OLDER}</p>{/if}
  {#if editing}<p>What you changed in an answer isn’t armed, and closing drops it.</p>{/if}
  <form method="dialog">
    <button class="main" type="button" onclick={undo} disabled={closing}>{closing ? "Closing…" : count ? `Undo ${them} and close` : editing ? "Drop it and close" : "Close it"}</button>
    <button disabled={closing}>Keep it open</button>
  </form>
</dialog>
