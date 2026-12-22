<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";

  // `on_close` in src-tauri/src/main.rs sends this when a fault could still be met.
  let count = $state(0);
  let closing = $state(false);
  let dialog: HTMLDialogElement;
  const them = $derived(count === 1 ? "the fault" : "the faults");

  function ask(e: Event) {
    count = (e as CustomEvent<number>).detail;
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
  <h2 id="closing">{count === 1 ? "A fault is" : `${count} faults are`} still waiting</h2>
  <p>Closing undoes {count === 1 ? "it" : "them"}, so the app you are testing gets its usual answers again.</p>
  <form method="dialog">
    <button class="main" type="button" onclick={undo} disabled={closing}>{closing ? "Undoing…" : `Undo ${them} and close`}</button>
    <button disabled={closing}>Keep it open</button>
  </form>
</dialog>
