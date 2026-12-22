<script lang="ts">
  import listening from "../../../docs/assets/mark-listening.svg";
  import mark from "../../../docs/assets/mark.svg";
  import { standing, type Armed } from "./fault.ts";

  interface Props {
    fault: Armed;
    trouble: string;
    onundo: () => void;
    ondone: () => void;
    /** Take the focus when it appears: the button that armed it is gone. */
    focus?: boolean;
  }
  let { fault, trouble, onundo, ondone, focus = false }: Props = $props();
  const now = $derived(standing(fault));
</script>

<div class="standing">
  <picture>
    {#if now.live}<source media="(prefers-reduced-motion: no-preference)" srcset={listening} />{/if}
    <img src={mark} alt="" width="32" height="32" class={{ quiet: !now.live }} />
  </picture>
  <div class="words" role="status">
    <p><strong>{now.text}</strong></p>
    {#if now.but}<p>{now.but}</p>{/if}
    {#if trouble}<p>{trouble}</p>{/if}
  </div>
  <button onclick={now.live ? onundo : ondone} {@attach (b: HTMLButtonElement) => { if (focus) b.focus(); }}>{now.live ? "Undo" : "Done"}</button>
</div>

<style>
  .standing {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
  }
  .words {
    flex: 1 1 200px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  picture {
    display: flex;
    flex: none;
  }
  .quiet {
    opacity: 0.55;
  }
</style>
