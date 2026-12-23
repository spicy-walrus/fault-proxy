<script lang="ts">
  import { ICONS, type IconName } from "./icons.ts";

  let { name }: { name: IconName } = $props();
</script>

<!-- Never the only name of a button: a screen reader doesn't see it. -->
<svg class="icon i-{name}" viewBox="0 0 24 24" aria-hidden="true">{@html ICONS[name]}</svg>
