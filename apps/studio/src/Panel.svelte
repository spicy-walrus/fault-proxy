<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";

  let { title, wide = false, onclose, children }: { title: string; wide?: boolean; onclose: () => void; children: Snippet } = $props();
</script>

<aside class={{ wide }} aria-label={title}>
  <header>
    <h2>{title}</h2>
    <button class="bare" onclick={onclose} aria-label="Close"><Icon name="x" /></button>
  </header>
  {@render children()}
</aside>

<style>
  aside {
    display: flex;
    flex-direction: column;
    flex: 0 0 288px; /* its three buttons side by side */
    overflow: auto;
    border-left: 1px solid var(--line);
    padding: 14px;
    background: var(--side);
  }
  .wide {
    flex-basis: 470px;
  }
  /* The bottom of a sheet, in reach however long the words above are. */
  aside :global(.buttons) {
    position: sticky;
    bottom: -14px;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: -14px;
    border-top: 1px solid var(--line);
    padding: 10px 0 14px;
    background: var(--side);
  }
  aside :global(.buttons button) {
    padding-inline: 7px;
  }
  aside :global(.buttons p) {
    flex: 1 0 100%;
    box-sizing: border-box;
    margin: 0;
  }
  aside :global(.buttons .problem) {
    border: 1px solid var(--text);
    border-radius: 8px;
    padding: 8px 12px;
  }
  /* The system hides its own until you scroll, and then nothing says that there is more. */
  aside::-webkit-scrollbar {
    width: 10px;
  }
  aside::-webkit-scrollbar-thumb {
    border: 2px solid var(--side);
    border-radius: 5px;
    background: var(--muted);
  }
  /* A small window, or a large zoom, has no room for both: it covers the list, which keeps its place underneath. Behind the runs it covers nothing. */
  @media (max-width: 640px), (max-height: 480px) {
    aside {
      position: fixed;
      z-index: 2;
      inset: 3px 0 0;
      border-left: 0;
    }
    :global(main:has(aside:not([hidden] *)) > :not(.body, .card)),
    :global(main:has(aside:not([hidden] *)) .body > nav),
    :global(main:has(aside:not([hidden] *)) .rest > :not(.split)),
    :global(main:has(aside:not([hidden] *)) .cover),
    :global(main:has(aside:not([hidden] *)) .grid) {
      visibility: hidden;
    }
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
  }
</style>
