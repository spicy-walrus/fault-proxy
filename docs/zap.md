# Passive security checks with ZAP

[ZAP](https://www.zaproxy.org) reads the traffic of a test run and reports weaknesses in it, such as a cookie without `HttpOnly` or a missing security header. It
sits behind zesty-fault-proxy, so your app and your tests don't change:

```mermaid
flowchart LR
  A[Your app] --> Z[zesty-fault-proxy] --> P[ZAP] --> S[Your API]
```

**Only use this against systems you have approval to test.** This setup only reads: it sends no attack. zesty-fault-proxy is not a scanner and won't become one.
**Don't run active scans through this setup.** ZAP sits behind zesty-fault-proxy, so a request ZAP makes itself never meets the write block.

## Set it up

You need Docker. Use test accounts: [ZAP stores what zesty-fault-proxy doesn't](#what-zap-keeps). Work in an empty folder.

**1. Start ZAP,** in safe mode, without the add-ons that attack or crawl:

```sh
export ZAP_KEY=$(openssl rand -hex 16)
docker run -d --name zap -p 127.0.0.1:8080:8080 -v zap-home:/home/zap/.ZAP \
  zaproxy/zap-stable@sha256:5ccfff9a411743ab2615136a2edd7416bec9ce41572fa94e935df38c14adb2b6 \
  zap.sh -daemon -silent -notel -host 0.0.0.0 -port 8080 -config view.mode=safe -config api.key="$ZAP_KEY" \
  -config 'api.addrs.addr.name=.*' -config api.addrs.addr.regex=true \
  -addonuninstall ascanrules -addonuninstall domxss -addonuninstall bruteforce -addonuninstall fuzz \
  -addonuninstall spider -addonuninstall spiderAjax -addonuninstall client -addonuninstall quickstart \
  -addonuninstall soap -addonuninstall openapi -addonuninstall scripts
zap() { curl -s --noproxy '*' -H "X-ZAP-API-Key: $ZAP_KEY" "http://127.0.0.1:8080/$1"; }
until zap JSON/core/view/version/ | grep -q '"version"'; do sleep 1; done
```

`-p 127.0.0.1:` keeps it on your machine, and `-silent` stops it calling home. To use another port, change every `8080`
here: when ZAP's own port and the published one differ, ZAP takes your API calls for traffic to pass on.

**2. Let ZAP read your API and nothing else.** Without this it also decrypts every other host the app talks to, and the app refuses those connections:

```sh
zap 'JSON/network/action/addPassThrough/?enabled=true&authority=%5E(%3F!api%5C.example%5C.com(:%5Cd%2B)%3F%24).*%24'
```

That is `^(?!api\.example\.com(:\d+)?$).*$`, encoded: every host except `api.example.com`. Put your own host in it.

**3. Start zesty-fault-proxy in front of it,** trusting ZAP's certificate:

```sh
zap OTHER/network/other/rootCaCert/ > zap-ca.pem
zesty-fault-proxy serve --upstream-proxy 127.0.0.1:8080 --upstream-ca zap-ca.pem
```

**4. In a second terminal,** start a session as usual, with your API in `targets`, and run your app or tests through it.

**5. Read the findings** in the first folder's shell, once ZAP has caught up (`recordsToScan` is 0):

```sh
zap JSON/pscan/view/recordsToScan/
zap 'JSON/core/view/alerts/?baseurl=https://api.example.com'
```

Each finding is a hint to check, not proof of a hole.

## What ZAP sees

| Request | Does ZAP see it? |
|---|---|
| Forwarded | Yes, the request and the API's real reply |
| Answered by a rule: an injected 503, a mocked reply | **No.** It gets no findings, and an endpoint you always mock is never checked |
| Changed by `rewrite` | Yes, as the API sent it. Your change is made afterwards |
| Refused by the write block | No |

So a run full of faults checks little. For the best coverage, add a run without rules.

**ZAP hides a bad server certificate.** It accepts any certificate from the API, even one that zesty-fault-proxy alone would refuse with a 502. Check certificates without ZAP.

If ZAP stops, forwarded requests get a 502 and the outcome `upstream-error`. Rules still answer. The chain is for the whole daemon, so every session goes through ZAP.

## What ZAP keeps

ZAP writes whole requests and replies to its volume: `Authorization` and `Cookie` values, query strings, passwords in bodies and tokens in replies. zesty-fault-proxy keeps none of these on disk.
Its HAR, saved runs and redaction change nothing in ZAP. Treat the volume, and any ZAP report, as secret.

Between runs, start a new ZAP session. When you finish, delete the container and its volume:

```sh
zap 'JSON/core/action/newSession/?overwrite=true'   # deleting only the alerts leaves the requests
docker rm -f zap && docker volume rm zap-home
```
