# For agents that change this repository

If you *use* zesty to test an app, this is not for you: read [the skill](skills/zesty-fault-proxy/SKILL.md).

zesty (the program is `zesty-fault-proxy`) is a local HTTPS proxy that makes an app's requests fail, slow down or change, and keeps its writes from the real API. People put real apps with real accounts behind it:
a mistake here can be a real payment.

| Where | What |
|---|---|
| `src/`, `tests/` | The program, in Rust. `engine.rs` judges a request, `proxy.rs` carries it, `control.rs` is the API, `main.rs` the commands, `mcp.rs` the tools for agents |
| `docs/spec/` | What it promises. [00-overview](docs/spec/00-overview.md) has the safety model, [06](docs/spec/06-contract-tests.md) the cases that tests must hold. `docs/decisions/`: why it is built so |
| `schema/`, `examples/` | The rule format, and files that must be valid in it |
| `adapters/`, `apps/studio/` | The npm package and the Maestro scripts; the desktop app (Tauri, Svelte) |
| `vendor/` | [Somebody else's code, with our mends](vendor/README.md) |

## Five promises

Each change keeps them. If a task seems to need one broken, stop and ask.

1. **No write reaches the real API unless it was allowed, and zesty never says otherwise.** When it can't tell, it says that it can't tell, and takes the careful way.
2. **What is armed can always be seen, by whom, and undone.**
3. **What the app can do, the commands and the MCP tools can do too,** or their page says why not.
4. **A stranger can use it with the public docs alone.** Nothing depends on somebody's machine, device or account.
5. **What can do harm is off until a person allows it.** An agent, a script or a default never allows it for them. What was allowed is seen, by whom, and can be taken back.

## Commands

**The test first.** Write it, run it, and keep the line with which it fails: that line belongs in your report. That it *would* fail is no proof.

From the root. The first build takes some minutes, later ones seconds.

```sh
cargo test --locked --test engine sequences   # one file in tests/, and a part of a test's name
cargo test --locked --lib sessions::          # the tests inside src/sessions.rs
```

What CI asks for:

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                                      # one to two minutes
cargo test --locked --lib --manifest-path vendor/ipstack/Cargo.toml  # only if you touched vendor/
cargo build --locked                                                 # npm test starts this program itself
(cd adapters/npm && npm ci --ignore-scripts && npm run check && npm test)
uv run scripts/check_schema.py
cargo deny --locked check                                            # only if a dependency changed; for the app's in apps/studio/src-tauri
```

For the app, on a Mac, and also when `src/` changed what it uses. The page first, as the program embeds it:

```sh
(cd apps/studio && npm ci --ignore-scripts && npm run check && npm test && npm run build)
(cd apps/studio/src-tauri && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked)
(cd apps/studio && npx playwright install webkit && npm run page)    # the page in a browser; only if apps/studio changed
```

**A reply of the API changed, if only by one field?** Then do these four, or say in your report why one isn't needed:

1. `npm run generate` in `adapters/npm`. Forgotten, `npm run check` says "is stale".
2. [The API's page](docs/spec/02-control-api.md), and [the commands'](docs/spec/04-cli.md) if one prints it.
3. [The page of the agents' tools](docs/spec/03-mcp.md): most of them show a new field by themselves, their page doesn't.
4. The app's tests, above, also if nothing in `apps/` changed: it reads many of the same replies.

**Not generated:** `schema/rules.schema.json`. A new key in a rule goes there by hand, with a file in
`tests/rules-corpus/` that has it.

## Trying it out

- **Never use the daemon that may be running** (ports 8899 and 8790): somebody's phone or test may depend on it. Start your own, with a folder and ports of its own:

  ```sh
  cargo build --locked
  export FAULT_PROXY_HOME="$(mktemp -d)"
  target/debug/zesty-fault-proxy serve --port 0 --control-port 0 > "$FAULT_PROXY_HOME/out" 2>&1 & mine=$!
  until grep -q '^  control' "$FAULT_PROXY_HOME/out"; do kill -0 $mine || { cat "$FAULT_PROXY_HOME/out"; break; }; sleep 0.1; done
  export FAULT_PROXY_CONTROL="$(awk '/^  control/{print $2}' "$FAULT_PROXY_HOME/out")"
  target/debug/zesty-fault-proxy status
  kill $mine
  ```

  **Both variables have to be there for each command.** Without them it goes to the daemon at 8790. If your shell forgets them between two calls, write them in front of the command.
- End only what you started, by its number. No `pkill`, no `zesty-fault-proxy stop` without your own `FAULT_PROXY_CONTROL`.
- Leave the machine's proxy, network and certificates alone. `device attach`, `simulator attach` and `restore` change them.
- No real API, in a test or by hand. Let a server on 127.0.0.1 stand in, as `tests/proxy.rs` does.

## Before you say that it is done

- You have seen the new test fail without your change, for the reason it is there, and you say with which line.
- What a person types or sees has changed in `docs/spec/`, and in the README, the skill and the app where they name it. One line in `docs/releases/next.md` if a user would notice.
- The change is no wider than what was asked. What else you found, you say.
- You say what you did not check.

**Rust:** [the rules](docs/rust.md), one page. **The app:** the page never gets the control secret and never calls the daemon, only its Rust half does; it has no rules, proxy or list of its own. [What it may and may not do](docs/design/desktop-app.md#what-the-app-may-and-may-not-do).
**Words,** in docs, messages and comments: short and plain, and only what is known.

## Not without the owner

A push to `main`, a tag, a release. A new dependency, or a change in `vendor/`. Anything that breaks a command, a reply of the API or a rule file that works today. Weaker checks: an `allow` outside a test module, a test taken out, a limit raised.
