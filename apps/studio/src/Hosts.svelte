<script lang="ts">
  import Icon from "./Icon.svelte";
  import { FOR_ALL, and, hostOf, plain, readsNow, remembered } from "./reads.ts";

  interface Props {
    /** What the session was told to read. */
    targets: string[];
    /** Read because rules name them. */
    named: string[];
    /** What went wrong with the last one, in words. */
    told: string;
    onread: (host: string) => void;
    onstop: (host: string) => void;
  }
  let { targets, named, told, onread, onstop }: Props = $props();

  const before = $derived(remembered().filter(h => !targets.includes(h)));
  let text = $state("");
  const host = $derived(hostOf(text));
  let wrong = $state("");

  function send(e: SubmitEvent) {
    e.preventDefault();
    wrong = plain(text) ? "zesty can read https only, and would refuse this address over plain http. If your app uses https there, give it without http://." : host ? "" : "That is no address. It looks like api.example.com.";
    if (wrong || !host) return;
    onread(host);
    text = "";
  }
</script>

<form onsubmit={send} class={{ asked: !targets.length }}>
  <h2>{targets.length ? "The API you are testing" : "Which address does your app talk to?"}</h2>
  {#if targets.length}
    <ul>
      {#each targets as target (target)}
        <li><code>{target}</code><button type="button" onclick={() => onstop(target)} aria-label="Stop reading {target}">Stop reading</button></li>
      {/each}
    </ul>
  {:else if !named.length}
    <p class="quiet">Until zesty knows it, it lets everything pass by unread, and you can’t fail or change anything here.</p>
  {/if}
  {#if before.length}
    <p class="before"><span>From before:</span>{#each before as host (host)}<button type="button" onclick={() => onread(host)}>Read {host}</button>{/each}</p>
  {/if}
  <div class="field">
    <input type="text" bind:value={text} oninput={() => (wrong = "")} placeholder={targets.length ? "Another address" : "api.example.com"} aria-label="Address of the API" aria-invalid={!!wrong} spellcheck="false" autocomplete="off" autocapitalize="off" />
    <button class={{ main: !targets.length }} type="submit">Read it</button>
  </div>
  {#if wrong || told}
    <p role="alert">{wrong || told}</p>
  {:else}
    <p role="status">{#if targets.length}<Icon name="check" />{readsNow(targets)} {FOR_ALL}{:else if named.length}zesty reads {and(named)} only while a rule names {named.length > 1 ? "them" : "it"}, also a used-up one, and blocks every write there that this session doesn’t allow. You find the rules under “armed”, at the top.{:else}You can skip this. If you don’t know the address, connect your app first: zesty then shows which ones it uses.{/if}</p>
  {/if}
</form>

<style>
  form {
    margin-bottom: 26px;
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 18px 20px;
    background: var(--panel);
  }
  .asked {
    border-color: var(--edge);
  }
  h2,
  p {
    margin: 0;
  }
  h2 {
    font-size: 18px;
    line-height: 1.25;
  }
  .quiet {
    margin-top: 4px;
    color: var(--muted);
  }
  ul {
    display: grid;
    gap: 6px;
    margin: 10px 0 0;
    padding: 0;
    list-style: none;
  }
  li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 12px;
  }
  code {
    overflow-wrap: anywhere;
    font-weight: 600;
  }
  li button {
    min-height: 28px;
    padding: 0 10px;
    font-size: 13px;
  }
  .before {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-top: 12px;
    overflow-wrap: anywhere;
  }
  .field {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin: 12px 0 0;
  }
  input {
    flex: 1 1 220px;
    box-sizing: border-box;
    min-width: 0;
    min-height: 36px;
    border: 1px solid var(--muted);
    border-radius: 8px;
    padding: 0 12px;
    background: var(--win);
    color: var(--text);
    font: 14px "JetBrains Mono", ui-monospace, monospace;
  }
  p[role] {
    margin-top: 10px;
    font-size: 14px;
  }
  p[role] :global(svg) {
    margin-right: 6px;
    vertical-align: -2px;
  }
  p[role]:empty {
    display: none;
  }
</style>
