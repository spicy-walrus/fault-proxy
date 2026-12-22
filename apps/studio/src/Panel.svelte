<script lang="ts">
  import type { Snippet } from "svelte";

  let { title, onclose, children }: { title: string; onclose: () => void; children: Snippet } = $props();
</script>

<aside aria-label={title}>
  <header>
    <h2>{title}</h2>
    <button onclick={onclose}>Close</button>
  </header>
  {@render children()}
</aside>

<style>
  aside {
    flex: 0 0 300px;
    overflow: auto;
    border-left: 1px solid var(--line);
    padding: 14px 18px;
    background: var(--side);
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
  /* A small window, or a large zoom, has no room for both: it covers the list, which keeps its place underneath. */
  @media (max-width: 640px), (max-height: 480px) {
    aside {
      position: fixed;
      z-index: 2;
      inset: 3px 0 0;
      border-left: 0;
    }
    :global(main:has(aside) > :not(.split, .card)),
    :global(main:has(aside) .grid) {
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
