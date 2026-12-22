<script lang="ts">
  import { outcome } from "./flows.ts";

  let { name, pop = false }: { name: string; pop?: boolean } = $props();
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
      {/if}
    </svg>
  {/key}
  {shown.word}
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
    stroke: #21b5a0;
  }
  .served {
    fill: #e67e06;
  }
  .slowed {
    fill: #2e8ff0;
  }
  .blocked {
    fill: #d62839;
  }
  .failed {
    fill: #c04fb0;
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
