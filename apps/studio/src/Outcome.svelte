<script lang="ts">
  import { outcome } from "./flows.ts";

  let { name, pop = false, bare = false, times = "" }: { name: string; pop?: boolean; bare?: boolean; /** How often, when one row stands for many. */ times?: string } = $props();
  const shown = $derived(outcome(name));
</script>

<!-- Solid: zesty did it, with an edge in the text colour. Outline: it didn't. The word is always there. -->
<span class="outcome">
  {#key pop}
    <svg class={{ pop }} viewBox="-1 -1 26 26" width="16" height="16" aria-hidden="true">
      {#if shown.shape === "arrow"}
        <path class="line forwarded" d="M2.5 12h18.5M13.5 4.5 21 12l-7.5 7.5" />
      {:else if shown.shape === "wedge"}
        <path class="solid served" d="M.5 6.5h23a11.500 11.500 0 0 1-23 0Z" /><path class="cut" d="M12 7.5v8.300M12 7.500 5.800 13.700M12 7.500l6.200 6.200" />
      {:else if shown.shape === "halves"}
        <path class="solid served" d="M10.800 3.500v13a6.500 6.500 0 0 1 0-13ZM13.200 7.500v13a6.500 6.500 0 0 0 0-13Z" />
      {:else if shown.shape === "drop"}
        <path class="solid slowed" d="M12 1.800c3.600 4.700 6 7.700 6 10.900a6 6 0 0 1-12 0c0-3.200 2.400-6.200 6-10.900Z" />
      {:else if shown.shape === "stop"}
        <path class="solid blocked" d="M8.100 2.500h7.800l5.600 5.600v7.800l-5.600 5.600H8.100l-5.600-5.600V8.100Z" /><path class="cut" d="M7.500 12h9" />
      {:else if shown.shape === "diamond"}
        <path class="solid failed" d="M12 .8 23.200 12 12 23.200.8 12Z" /><path class="cut" d="M14.500 3 8.800 11.200h6.400L9.500 21" />
      {:else if shown.shape === "warning"}
        <path class="line" d="M12 3.500 21.500 20h-19ZM12 10v4.500M12 17.200v.1" />
      {:else if shown.shape === "pipe"}
        <path class="line" d="M2.500 7.500h19M2.500 16.500h19M6 12h3M11 12h3M16 12h3" />
      {:else if shown.shape === "turn"}
        <path class="solid served" d="M3.500 21.500V13A6.500 6.500 0 0 1 10 6.500h3V2l8.500 7.500L13 17v-4.500h-2.500a1.500 1.500 0 0 0-1.500 1.500v7.500Z" />
      {:else if shown.shape === "shield"}
        <path class="solid blocked" d="M12 1.500 21 4.800v6.700c0 5.500-3.800 9.200-9 11-5.200-1.800-9-5.500-9-11V4.800Z" /><path class="cut" d="M8.800 8.300l6.400 6.400M15.200 8.300l-6.400 6.400" />
      {:else if shown.shape === "cap"}
        <path class="solid closed" d="M1.500 7.500H13V3.500h6v17h-6v-4H1.500Z" /><path class="cut" d="M13 7.500v9" />
      {:else if shown.shape === "unslipped"}
        <path class="line unchanged" d="M9.800 5v14a7 7 0 0 1 0-14ZM14.200 5v14a7 7 0 0 0 0-14Z" />
      {:else if shown.shape === "hourglass"}
        <path class="line" d="M5.500 2.500h13M5.500 21.500h13M7.500 2.500c0 5 4.500 6 4.500 9.500s-4.500 4.500-4.500 9.500M16.500 2.500c0 5-4.500 6-4.500 9.500s4.500 4.500 4.500 9.500" />
      {:else if shown.shape === "cross"}
        <path class="line" d="M.8 12h5.700M17.500 12h5.700M9 9l6 6M15 9l-6 6" />
      {:else if shown.shape === "sliced"}
        <path class="solid slowed" d="M12 1.800c2.600 3.400 4.600 5.900 5.500 8.200H6.500c.900-2.300 2.900-4.800 5.500-8.200Z" /><path class="line dripped" d="M6 14.500a6 6 0 0 0 12 0" />
      {:else if shown.shape === "halved"}
        <path class="solid served" d="M10.800 5.500v13a6.500 6.500 0 0 1 0-13Z" /><path class="line unchanged" d="M14.500 8.500l6 7M20.500 8.500l-6 7" />
      {:else if shown.shape === "socket"}
        <path class="line forwarded" d="M2 8h19M17 4l4 4-4 4M22 16H3M7 12l-4 4 4 4" />
      {:else if shown.shape === "parted"}
        <path class="line" d="M2 8h6M16 8h5M17.500 4.500 21 8l-3.500 3.500M22 16h-6M8 16H3M6.500 12.500 3 16l3.500 3.500" />
      {:else if shown.shape === "page"}
        <path class="solid served" d="M4.500 1.500h10L19.500 6.500v16h-15Z" /><path class="cut" d="M8.800 10.500l6.400 6.400M15.200 10.500l-6.400 6.400" />
      {/if}
    </svg>
  {/key}
  {#if !bare}{shown.word}{times && ` · ${times}`}{/if}
</span>

<style>
  .outcome {
    display: flex;
    align-items: center;
    gap: 7px;
    font-weight: 600;
  }
  svg {
    flex: none;
  }
  path {
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .solid {
    stroke: var(--text);
    stroke-width: 1.4;
  }
  .line {
    fill: none;
    stroke: var(--muted);
    stroke-width: 2.2;
  }
  .cut {
    fill: none;
    stroke: var(--win);
    stroke-width: 2.4;
  }
  .line.forwarded {
    stroke: var(--fwd);
  }
  .line.unchanged {
    stroke: var(--srv);
  }
  .line.dripped {
    stroke: var(--thr);
    stroke-dasharray: 2.800 3.900;
  }
  .served {
    fill: var(--srv);
  }
  .slowed {
    fill: var(--thr);
  }
  .blocked {
    fill: var(--blk);
  }
  .failed {
    fill: var(--fal);
  }
  .closed {
    fill: var(--muted);
  }
  @media (prefers-reduced-motion: no-preference) {
    .pop {
      animation: pop 0.45s cubic-bezier(0.2, 0.9, 0.3, 1);
    }
  }
  @keyframes pop {
    from {
      transform: scale(0.45);
    }
    60% {
      transform: scale(1.18);
    }
  }
</style>
