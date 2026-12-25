<!-- docs/assets/mark.svg in the colours that the window wears: the citrus has the edition's, the network the mood's. -->
<svg viewBox="0 0 256 256" width="28" height="28" aria-hidden="true">
  <circle class="ground ring" cx="128" cy="128" r="113" />
  <g transform="translate(128 128) scale(.84) translate(-128 -128)">
    <path class="citrus" d="M128 128V36A92 92 0 0 0 48.300 82ZM128 128 48.300 82A92 92 0 0 0 36 128ZM128 128H36A92 92 0 0 0 48.300 174ZM128 128 48.300 174A92 92 0 0 0 128 220Z" />
    <path class="network" d="M128 36a92 92 0 0 1 0 184Z" />
    <path class="wire" d="M128 84h34v28h40M128 128h64M128 172h28v-22h32M128 36v184" />
    <g class="dots"><circle cx="202" cy="112" r="8" /><circle cx="192" cy="128" r="8" /><circle cx="188" cy="150" r="8" /></g>
  </g>
</svg>

<style>
  svg {
    flex: none;
  }
  .ground {
    fill: var(--side);
  }
  .ring {
    stroke: var(--edge);
    stroke-width: 14;
  }
  .citrus {
    fill: var(--brand);
    stroke: var(--side);
    stroke-width: 7;
    stroke-linejoin: round;
  }
  .network {
    fill: var(--text);
  }
  .wire {
    fill: none;
    stroke: var(--side);
    stroke-width: 8;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .dots {
    fill: var(--teal);
  }
</style>
