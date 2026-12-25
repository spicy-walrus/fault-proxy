<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import type { BadLine } from "./devices.ts";
  import { and } from "./reads.ts";

  let { lines }: { lines: BadLine[] } = $props();

  // `goes_on` in src-tauri/src/main.rs sends this the first time that the window is closed.
  let count = $state(0);
  let dialog: HTMLDialogElement;

  $effect(() => {
    const say = (e: Event) => {
      count = (e as CustomEvent<number>).detail;
      dialog.showModal();
    };
    addEventListener("goes-on", say);
    return () => removeEventListener("goes-on", say);
  });
</script>

<dialog bind:this={dialog} aria-labelledby="goes-on" onclose={() => void invoke("go_on")}>
  <h2 id="goes-on">zesty Studio goes on in the menu bar</h2>
  <p>{#if count}{count === 1 ? "Your fault stays" : `Your ${count} faults stay`} armed. {/if}{#if lines.length}The line of {and(lines.map(l => l.name))} stays bad until its time is over. {/if}The icon at the top of the screen is orange as long as anything is armed or a phone’s line is bad, and brings this window back.</p>
  <p>To end the app, choose Quit in its menu.</p>
  <form method="dialog"><button class="main">All right</button></form>
</dialog>
