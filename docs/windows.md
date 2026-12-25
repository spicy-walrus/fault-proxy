# On Windows, through WSL 2

There is no Windows program yet. The Linux one runs in WSL 2, on a PC with an Intel or AMD processor. curl on Windows goes through it, without a proxy setting in Windows, and an agent there can use it as an MCP server. Tried with 0.6.0 on Windows 11 with Ubuntu 24.04; [what wasn't tried](#what-wasnt-tried) is below.

## 1. In Ubuntu: install and start

It needs Ubuntu 24.04 or newer: `wsl --install -d Ubuntu-24.04` in PowerShell, if you have none; where WSL itself is missing, Windows wants an administrator for that. Then, in Ubuntu:

```sh
v=v0.7.0; n=zesty-fault-proxy-$v-x86_64-unknown-linux-gnu
u=https://github.com/spicy-walrus/zesty-fault-proxy/releases/download/$v/$n.tar.gz
cd "$(mktemp -d)" && curl -fsSLO $u -O $u.sha256 && sha256sum -c $n.tar.gz.sha256 && tar -xzf $n.tar.gz
sudo install $n/zesty-fault-proxy /usr/local/bin/
```

A first try, for which no API is called:

```sh
cat > app.yaml <<'YAML'
version: 1
targets: [api.example.test]       # the hosts to read
rules:
  - id: fails-once
    match: { method: GET, path: /status }
    respond:
      sequence:
        - { status: 503 }         # the first request
        - { status: 200 }         # every one after it
YAML

zesty-fault-proxy start
zesty-fault-proxy session new demo --port 8901 --rules app.yaml
zesty-fault-proxy ca export --pem demo-ca.pem
cp demo-ca.pem "$(wslpath "$(cmd.exe /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r')")/"    # into your user folder in Windows
```

Copy only what `ca export` wrote. `ca.pem` in zesty-fault-proxy's own folder holds the private key: it stays in Ubuntu.

## 2. In PowerShell: send something through it

```powershell
cd $env:USERPROFILE
foreach ($m in 'GET','GET','POST') { curl.exe --proxy http://127.0.0.1:8901 --cacert demo-ca.pem --ssl-revoke-best-effort -sS -o NUL -w "$m %{http_code}\n" -X $m https://api.example.test/status }
```

It prints 503, then 200, and 403 for the write that was blocked.

- **"Could not connect to server" right after the start:** wait a second. Windows has to open its way into WSL first. On the PC where it was tried that took up to 0.7 seconds; a slower one may need longer. In a script, try again until it connects.
- **`--ssl-revoke-best-effort` has to be there.** Windows' own curl asks whether a certificate was revoked, and nobody can answer that for this one. Don't use `--insecure` instead: it takes any certificate from anybody.

## 3. An agent on Windows

Put this into your agent's settings, where its MCP servers stand. `wsl -l` shows what your Ubuntu is called:

```json
{ "mcpServers": { "zesty-fault-proxy": { "command": "wsl.exe", "args": ["-d", "Ubuntu-24.04", "-e", "/usr/local/bin/zesty-fault-proxy", "mcp"] } } }
```

The control secret isn't copied to Windows.

## Does it still run?

It goes on in the background when you close the Ubuntu window. `wsl --shutdown`, a restart of Windows, or WSL itself can end it, and nothing on your screen says so. So look before you trust a test:

```powershell
curl.exe -s -o NUL -w "%{http_code}\n" http://127.0.0.1:8790/v1/health    # 401: it runs. 000: it doesn't
```

**While it is gone, a program that has it as its proxy gets no answer,** and nothing of it reaches the API. **After a new start it has forgotten your hosts and sessions,** and what gets through then is real until you name them again. So stop your apps first, or start it with your hosts: `zesty-fault-proxy start --target api.example.com`.

## What wasn't tried

- **Ubuntu's steps as an ordinary user on Windows.** On Windows they ran as root. As an ordinary user they ran in an Ubuntu container without Windows, so without the last line, which copies the certificate over.
- A whole agent. The server gave its first answer through `wsl.exe`, no more.
- More than five minutes in the background, a computer that sleeps and wakes, WSL before 3.0, and a Linux without systemd.
- A browser, Node or Python on Windows. The addresses are the same as in [Send your program through it](../README.md#send-your-program-through-it).
- **Phones.** One over Wi-Fi needs WSL's mirrored network and a rule in Windows' firewall; a phone on USB, and so `adb`, belongs to Windows, not to Ubuntu.
- [The Docker image](containers.md) with Docker or Podman on Windows.

## When you're done

In Ubuntu: `zesty-fault-proxy session end demo`, then `zesty-fault-proxy stop`. To remove it, `sudo rm /usr/local/bin/zesty-fault-proxy`, and `demo-ca.pem` in both places. Its CA and settings stay in `~/.config/fault-proxy` in Ubuntu: [uninstalling](install.md#uninstalling).
