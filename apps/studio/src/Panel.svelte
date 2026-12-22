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
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
  }
</style>
