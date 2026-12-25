<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { badLines, lasts, says, type Place } from "./devices.ts";
  import type { Problem } from "./fault.ts";
  import { alter } from "./waits.svelte.ts";

  interface Props {
    /** The sessions whose phone has a bad line, and the devices, as zesty last said. */
    sessions: string[];
    devices: Place[];
    /** zesty answers. */
    alive: boolean;
    refresh: () => void;
  }
  let { sessions, devices, alive, refresh }: Props = $props();
  const lines = $derived(badLines(sessions, devices).map(l => ({ ...l, ...says(l) })));

  // zesty is asked every two seconds, and a lift lasts ten: in between this counts.
  const heard = $derived(devices ? Date.now() : 0);
  let now = $state(0);
  $effect(() => {
    if (!lines.length || !alive) return;
    const clock = setInterval(() => (now = Date.now()), 500);
    return () => clearInterval(clock);
  });
  const left = (secs: number) => Math.max(0, Math.ceil(secs - Math.max(0, now - heard) / 1000));

  // By its number: the phone may have another by the time that somebody presses.
  let ending = $state.raw<number[]>([]);
  let stuck = $state.raw<{ id: number; why: Problem }>();
  async function end(session: string, id: number) {
    ending = [...ending, id];
    stuck = undefined;
    await alter("end_line", { session, id }).catch(why => (stuck = { id, why: why as Problem }));
    ending = ending.filter(e => e !== id);
    refresh();
  }

  // A lift that somebody's change ended early proves nothing of its 10 seconds. zesty is asked once for each that is gone.
  const lifts = new Map<number, { session: string; name: string }>();
  let cut = $state.raw<{ id: number; says: string }[]>([]);
  $effect(() => {
    if (!alive) return;
    for (const { session, name, on } of lines) if (on?.line === "lift") lifts.set(on.id, { session, name });
    for (const [id, { session, name }] of lifts) {
      if (lines.some(l => l.session === session && (!l.on || l.on.id === id))) continue; // still on, or not known
      lifts.delete(id);
      void invoke<string | null>("cut_short", { session }).then(how => how && (cut = [...cut, { id, says: `The lift of ${name} ${how}.` }]), () => {});
    }
  });
</script>

{#each lines as line (line.session)}
  <div class="strip">
    {#if alive}
      <p><strong role="status">{line.what}</strong>{#if line.on?.left_secs !== undefined && line.on.line !== "ending"}{" "}{lasts(left(line.on.left_secs))} left.{/if} {line.more}{#if line.on && stuck?.id === line.on.id}{" "}<strong role="alert">{stuck.why === "refused" ? "zesty refused to end it." : "zesty didn’t answer, so it may or may not be off. Look again in a moment."}</strong>{/if}</p>
      {#if line.on && line.on.line !== "ending"}
        <button disabled={ending.includes(line.on.id)} onclick={() => void end(line.session, line.on!.id)} aria-label="End {line.name}’s bad line">{ending.includes(line.on.id) ? "Ending…" : "End it"}</button>
      {/if}
    {:else}
      <p><strong role="status">{line.name}’s line was bad on purpose.</strong> zesty doesn’t answer now, so it isn’t known how it is.</p>
    {/if}
  </div>
{/each}
{#each cut as { id, says: how } (id)}
  <div class="strip"><p><strong role="status">{how}</strong> It doesn’t show how your app bears 10 seconds of nothing.</p><button onclick={() => (cut = cut.filter(c => c.id !== id))}>All right</button></div>
{/each}
