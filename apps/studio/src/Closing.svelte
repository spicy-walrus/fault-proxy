<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { REAL } from "./rules.ts";

  // `on_close` in src-tauri/src/main.rs sends this when a fault could still be met, or an edit would be lost.
  let count = $state(0);
  let editing = $state(false);
  let real = $state(false);
  let closing = $state(false);
  let dialog: HTMLDialogElement;
  const them = $derived(count === 1 ? "the fault" : "the faults");

  function ask(e: Event) {
    ({ count, editing, real } = (e as CustomEvent<{ count: number; editing: boolean; real: boolean }>).detail);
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
  <h2 id="closing">{!count ? "Drop your edit?" : `${count === 1 ? "A fault is" : `${count} faults are`} still waiting`}</h2>
  {#if count}<p>Closing undoes {count === 1 ? "it" : "them"}, so the app you are testing gets its usual answers again.</p>{/if}
  {#if real}<p><strong>{REAL}</strong></p>{/if}
  {#if editing}<p>What you changed in an answer isn’t armed, and closing drops it.</p>{/if}
  <form method="dialog">
    <button class="main" type="button" onclick={undo} disabled={closing}>{closing ? "Closing…" : count ? `Undo ${them} and close` : "Drop it and close"}</button>
    <button disabled={closing}>Keep it open</button>
  </form>
</dialog>
