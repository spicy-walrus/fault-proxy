<script lang="ts">
  import Hosts from "./Hosts.svelte";
  import type { Place } from "./devices.ts";
  import { hangUp, seen, strayed } from "./help.ts";
  import Icon from "./Icon.svelte";
  import { first, possible, start, ways, type About } from "./setup.ts";

  interface Props {
    session: string;
    proxy: string;
    about: About;
    /** Those of this session. */
    devices: Place[];
    /** Back to the list, when there is one behind this. */
    onback: (() => void) | undefined;
    /** The hosts it reads because rules name them, if it has none of its own. */
    named: string[];
    /** What went wrong with the last host, in words. */
    told: string;
    onread: (host: string) => void;
    onstop: (host: string) => void;
  }
  let { session, proxy, about, devices, onback, named, told, onread, onstop }: Props = $props();
  const all = $derived(ways(session, proxy, about));
  // What the person picked. Until then, what fits the session.
  let picked = $state<string>();
  let how = $state<Record<string, number>>({});
  let copied = $state("");

  const way = $derived(all.find(w => w.id === (picked ?? start(all, about)))!);
  const at = $derived(how[way.id] ?? first(way));
  const guide = $derived(way.guides[at]!);

  const was = $derived(seen(guide, devices, session === "default" ? Number(proxy.slice(proxy.lastIndexOf(":") + 1)) : about.port));
  const terminal = $derived(guide.steps.some(s => s.terminal));
  const hung = $derived(hangUp(devices));

  async function copy(command: string) {
    await navigator.clipboard.writeText(command).then(() => (copied = command), () => (copied = ""));
    setTimeout(() => copied === command && (copied = ""), 1400);
  }
</script>

<section>
  {#if onback}<p class="back"><button onclick={onback}><Icon name="back" />Back to the requests</button></p>{/if}
  {#if hung}<div class="hung" role="status"><h3>{hung.what}</h3><p>{hung.why}</p></div>{/if}
  {#each strayed(devices) as { what, why } (what)}<div class="hung" role="status"><h3>{what}</h3><p>{why}</p></div>{/each}
  {#if about.rev !== null}<Hosts targets={about.targets} {named} {told} {onread} {onstop} />{/if}
  <h2>{about.rev !== null ? "Where does your app run?" : "What are you testing?"}</h2>
  <p class="quiet">Pick one and follow its steps. {onback ? "The commands are for the session that is open." : "This turns into the list of requests by itself."}</p>
  <!-- Radio buttons, so that the arrow keys go between them and the focus stays. -->
  <div class="tiles" role="radiogroup" aria-label="What are you testing?">
    {#each all as w (w.id)}
      <label class={{ tile: true, off: !possible(w) }}>
        <input type="radio" name="way" value={w.id} checked={w.id === way.id} onchange={() => (picked = w.id)} />
        <Icon name={w.id} />
        <span>{w.name}</span>
        <small>{possible(w) ? w.sub : "Not in this session"}</small>
      </label>
    {/each}
  </div>
  {#if way.guides.length > 1}
    <div class="how" role="radiogroup" aria-label="How">
      {#each way.guides as g, i (g.how)}
        <label class={{ off: g.no }}><input type="radio" name="how-{way.id}" value={i} checked={i === at} onchange={() => (how[way.id] = i)} />{g.how}</label>
      {/each}
    </div>
  {/if}
  {#if guide.no}
    <p class="no" role="status">{guide.no}</p>
  {:else}
    {#if terminal}<p class="quiet terminal">Commands go into the Terminal app of this Mac: copy one, paste it there and press Return.</p>{/if}
    <ol>
      {#each guide.steps as { title, does, command, seen: here } (title)}
        <li class={{ done: here && was?.tick }}>
          <h3>{title}</h3>
          {#if does}<p>{does}</p>{/if}
          {#if here && was}<p class="was" role="status">{was.text}</p>{/if}
          {#if command}
            <div class="command">
              <!-- Word by word, or a line could end inside "--endpoint". -->
              <code>{#each command.split(/(\s+)/) as part}{#if part.trim()}<span>{part}</span>{:else}{part}{/if}{/each}</code>
              <button class={{ copied: copied === command }} onclick={() => copy(command)} aria-label={copied === command ? "Copied" : `Copy: ${command}`}><Icon name={copied === command ? "check" : "copy"} />{copied === command ? "Copied" : "Copy"}</button>
            </div>
          {/if}
        </li>
      {/each}
    </ol>
    <div class="know">
      <Icon name="warn" />
      <h3>Good to know</h3>
      {#each guide.know as line (line)}<p>{line}</p>{/each}
    </div>
    {#if !onback && !hung}<p class="wait"><i></i>Waiting for the first request</p>{/if}
  {/if}
</section>

<style>
  section {
    flex: 1;
    min-width: 0;
    overflow: hidden scroll; /* always: WebKit gets the width wrong when a scrollbar comes or goes */
    padding: 26px max(14px, calc(50% - 440px)) 30px;
    font-size: 15px;
  }
  h2,
  h3,
  p {
    margin: 0;
  }
  h2 {
    font-size: 22px;
    line-height: 1.2;
  }
  h3 {
    font-size: 16px;
  }
  .back {
    margin-bottom: 18px;
  }
  .quiet {
    color: var(--muted);
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
    margin: 20px 0 16px;
  }
  label {
    position: relative;
    cursor: pointer;
  }
  /* There for the keyboard and a screen reader. Its label is what is seen. */
  input {
    position: absolute;
    inset: 0;
    margin: 0;
    opacity: 0;
    cursor: pointer;
  }
  label:has(:focus-visible) {
    outline: 3px solid var(--edge);
    outline-offset: 2px;
  }
  .tile {
    display: grid;
    grid-template-columns: 30px minmax(0, 1fr);
    align-items: center;
    gap: 0 14px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 14px;
    background: var(--panel);
    font-weight: 600;
    line-height: 1.25;
    transition: transform 0.16s, border-color 0.16s, background 0.16s;
  }
  .tile :global(svg) {
    grid-row: 1 / 3;
    width: 30px;
    height: 30px;
    stroke: var(--muted);
    stroke-width: 1.7;
    transition: stroke 0.16s;
  }
  small {
    color: var(--muted);
    font-weight: 400;
    font-size: 13.5px;
  }
  .tile:hover {
    border-color: var(--muted);
    background: var(--raise);
  }
  .tile:active {
    transform: scale(0.98);
  }
  .tile:has(:checked) {
    border-color: var(--edge);
    background: var(--raise);
    box-shadow: inset 0 0 0 1px var(--edge);
  }
  .tile:has(:checked) :global(svg) {
    stroke: var(--edge);
  }
  /* Faded, but it can be picked: it says why, and what to do. */
  .off > :is(span, :global(svg)) {
    opacity: 0.5;
  }
  .how {
    display: inline-flex;
    gap: 4px;
    margin: 0 0 12px;
    border: 1px solid var(--line);
    border-radius: 11px;
    padding: 3px;
    background: var(--win);
  }
  .how label {
    display: flex;
    align-items: center;
    min-height: 32px;
    border-radius: 8px;
    padding: 0 14px;
    font-weight: 600;
    font-size: 14px;
    transition: background 0.15s;
  }
  .how label.off {
    color: var(--muted);
  }
  .how label:hover {
    background: var(--raise);
  }
  .how label:has(:checked) {
    background: var(--accent);
    color: var(--on);
  }
  .no,
  ol,
  .know {
    border: 1px solid var(--line);
    border-radius: 12px;
    background: var(--panel);
  }
  .hung {
    margin-bottom: 18px;
    border: 1px solid var(--line);
    border-left: 3px solid var(--edge);
    border-radius: 0 10px 10px 0;
    padding: 12px 16px;
    background: color-mix(in srgb, var(--brand) 10%, var(--panel));
    overflow-wrap: anywhere;
  }
  .hung p {
    margin-top: 4px;
  }
  .no {
    padding: 16px 20px;
    overflow-wrap: anywhere;
    user-select: text;
  }
  ol {
    display: grid;
    gap: 18px;
    margin: 0;
    padding: 20px;
    list-style: none;
    counter-reset: step;
  }
  li {
    display: grid;
    grid-template-columns: 28px minmax(0, 1fr);
    gap: 4px 12px;
    counter-increment: step;
  }
  li::before {
    content: counter(step);
    display: grid;
    grid-row: 1 / 4;
    place-items: center;
    width: 26px;
    height: 26px;
    border-radius: 50%;
    background: var(--accent);
    color: var(--on);
    font-weight: 700;
    font-size: 14px;
  }
  /* The sign says it, not the colour alone. */
  li.done::before {
    background: color-mix(in srgb, var(--teal) 10%, var(--panel));
    color: var(--text);
    content: "✓" / "Done:";
  }
  .was {
    color: var(--text);
  }
  .terminal {
    margin-bottom: 10px;
  }
  li > * {
    grid-column: 2;
  }
  li p {
    color: var(--muted);
  }
  .command {
    display: flex;
    align-items: start;
    gap: 10px;
    margin-top: 6px;
  }
  code {
    flex: 1;
    min-width: 0;
    border: 1px solid var(--line);
    border-radius: 9px;
    padding: 7px 12px;
    background: var(--win);
    font: 500 14px/1.5 "JetBrains Mono", ui-monospace, monospace;
    font-variant-ligatures: none;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    user-select: text;
  }
  code span {
    display: inline-block;
    max-width: 100%;
  }
  .know {
    display: grid;
    grid-template-columns: 22px minmax(0, 1fr);
    gap: 4px 12px;
    margin-top: 12px;
    border-color: var(--line);
    padding: 14px 18px;
    background: color-mix(in srgb, var(--brand) 10%, var(--panel));
  }
  .know :global(svg) {
    width: 22px;
    height: 22px;
    stroke: var(--edge);
  }
  .know p {
    grid-column: 2;
    overflow-wrap: anywhere;
  }
  .wait {
    display: flex;
    align-items: center;
    gap: 16px;
    margin-top: 16px;
    color: var(--muted);
  }
  i {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--teal);
  }
  @media (prefers-reduced-motion: no-preference) {
    i {
      animation: wait 1.8s ease-in-out infinite;
    }
  }
  @keyframes wait {
    50% {
      opacity: 0.25;
      transform: scale(0.7);
    }
  }
  @container (max-width: 700px) {
    .tiles {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  @container (max-width: 460px) {
    .command {
      flex-direction: column;
      align-items: stretch;
    }
    .command button {
      align-self: start;
    }
  }
</style>
