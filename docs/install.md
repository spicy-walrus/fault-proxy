# Installing

| | Works on |
|---|---|
| Homebrew, or a download | Apple silicon Macs with macOS 11 or later. x86_64 Linux with glibc 2.39 or later, such as Ubuntu 24.04 or Debian 13 |
| [Docker](containers.md) | x86_64 and arm64 Linux, an older one too |
| From source | The same systems, with Rust and CMake. Linux needs libclang too |

Use the whole name with Homebrew, `spicy-walrus/tap/fault-proxy`. If you have a copy of your own, remove it: whichever comes first in your `PATH` is
the one that runs.

## Updating

End your sessions and stop the daemon first: a restart ends them. Then `brew upgrade fault-proxy`, or download the new version as below.

**Stop your apps before that, or start with your hosts:** `fault-proxy start --target api.example.com`. After a restart fault-proxy has forgotten them, and the writes of an app that keeps trying
are real from the moment it runs. `start` takes the options that you gave to `serve`.

## By hand

```sh
v=v0.5.2; n=fault-proxy-$v-aarch64-apple-darwin    # on Linux: n=fault-proxy-$v-x86_64-unknown-linux-gnu
u=https://github.com/spicy-walrus/zesty-fault-proxy/releases/download/$v/$n.tar.gz
curl -fsSLO $u -O $u.sha256
shasum -a 256 -c $n.tar.gz.sha256 && tar -xzf $n.tar.gz    # on Linux: sha256sum -c $n.tar.gz.sha256 && tar -xzf $n.tar.gz
```

Then put `$n/fault-proxy` in a folder on your `PATH`. macOS stops a copy downloaded with a browser, because the program isn't signed. This way it runs.
[All releases](https://github.com/spicy-walrus/zesty-fault-proxy/releases)

## From source

In a checkout:

```sh
cargo install --locked --path .
```

## From 0.3.0

[Five steps](releases/0.4.0.md), with `v=v0.5.2` in the second, and what changed. Then [what 0.5.0 refuses](releases/0.5.0.md#before-you-update-rule-files-that-are-now-refused).
