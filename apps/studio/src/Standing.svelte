<script lang="ts">
  import listening from "../../../docs/assets/mark-listening.svg";
  import mark from "../../../docs/assets/mark.svg";
  import Icon from "./Icon.svelte";
  import { standing, worked, type Armed } from "./fault.ts";

  interface Props {
    fault: Armed;
    /** What the app did next, in short. */
    more?: string | undefined;
    onundo: () => void;
    ondone: () => void;
    /** Take the focus when it appears: the button that armed it is gone. */
    focus?: boolean;
  }
  let { fault, more, onundo, ondone, focus = false }: Props = $props();
  const now = $derived(standing(fault));
</script>

<div class="standing">
  <picture class={{ worked: worked(fault) }}>
    {#if now.live}<source media="(prefers-reduced-motion: no-preference)" srcset={listening} />{/if}
    <img src={mark} alt="" width="32" height="32" class={{ quiet: !now.live && !worked(fault) }} />
    {#if worked(fault)}
      <svg class="tick" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="7" /><path d="M4.800 8.300 7 10.500l4.200-4.700" /></svg>
    {/if}
  </picture>
  <div class="words" role="status">
    <p><strong>{now.text}</strong></p>
    {#if now.but}<p>{now.but}</p>{/if}
    {#if more}<p>{more}.</p>{/if}
    {#if fault.left && now.live}<p>It was armed earlier, in the session {fault.session}.</p>{/if}
    {#if fault.stuck && now.live}<p>zesty didn’t answer, so this may still be armed. Try again.</p>{/if}
  </div>
  <button onclick={now.live ? onundo : ondone} {@attach (b: HTMLButtonElement) => { if (focus) b.focus(); }}>{#if now.live}<Icon name="undo" />Undo{:else}Done{/if}</button>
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
    position: relative;
    display: flex;
    flex: none;
  }
  .tick {
    position: absolute;
    right: -5px;
    bottom: -5px;
    stroke: var(--win);
    stroke-width: 1.500;
    fill: #21b5a0;
  }
  .tick path {
    fill: none;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  @media (prefers-reduced-motion: no-preference) {
    .worked {
      animation: worked 0.45s cubic-bezier(0.2, 0.9, 0.3, 1);
    }
  }
  @keyframes worked {
    40% {
      transform: scale(1.250);
    }
  }
  .quiet {
    opacity: 0.55;
  }
</style>
