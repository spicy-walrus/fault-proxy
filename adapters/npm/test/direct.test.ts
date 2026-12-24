// The control secret goes to the daemon and nowhere else, whatever proxy this computer is told to use.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { FaultProxy, FaultProxyError } from "../src/index.ts";

test("a proxy that Node is told to use never sees a call to the daemon", async () => {
  const seen: { daemon: (string | undefined)[]; proxy: (string | undefined)[] } = { daemon: [], proxy: [] };
  const stand = async (who: "daemon" | "proxy") => {
    const server = createServer((req, res) => {
      seen[who].push(req.headers.authorization);
      res.end(JSON.stringify({ version: "9", proxy: "127.0.0.1:1", ca_sha256: "x", sessions: [] }));
    }).listen(0, "127.0.0.1");
    // Node 24 asks a proxy for a tunnel, for http too. Node 26 sends it the request itself.
    server.on("connect", (req, socket) => {
      seen[who].push(req.headers.authorization);
      socket.end("HTTP/1.1 502 No tunnel\r\ncontent-length: 0\r\n\r\n");
    });
    await once(server, "listening");
    return { server, at: `127.0.0.1:${(server.address() as AddressInfo).port}` };
  };
  const [daemon, proxy] = [await stand("daemon"), await stand("proxy")];
  try {
    // Node reads these when it starts.
    const env = { ...process.env, NODE_USE_ENV_PROXY: "1", HTTP_PROXY: `http://${proxy.at}`, http_proxy: `http://${proxy.at}`, NO_PROXY: "", no_proxy: "" };
    const script = `import { FaultProxy } from ${JSON.stringify(new URL("../src/index.ts", import.meta.url).href)};
      await FaultProxy.connect({ control: "${daemon.at}", secret: "s3cret" });
      await fetch("http://api.example.test/").catch(() => {});`;
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], { env, stdio: ["ignore", "ignore", "inherit"] });
    assert.deepEqual(await once(child, "exit"), [0, null]);
    // The app's own request does go by the proxy: else this would show nothing.
    assert.deepEqual(seen, { daemon: ["Bearer s3cret"], proxy: [undefined] });
  } finally {
    daemon.server.close();
    proxy.server.close();
  }
});

test("a daemon that never answers, or breaks off half way, is an error and no wait for ever", async () => {
  const server = createServer((req, res) => {
    if (req.url === "/v1/health") return void res.end("{}");
    if (req.url!.includes("half")) {
      res.writeHead(200, { "content-length": "100" });
      res.write('{"matched":', () => res.destroy());
    }
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const fp = await FaultProxy.connect({ control: `127.0.0.1:${(server.address() as AddressInfo).port}`, secret: "s" });
    // Its own timeout and 10 s more: so half a second.
    const unknown = (e: unknown) => e instanceof FaultProxyError && e.status === 0 && /no reply within 0.5s: the outcome is unknown/.test(e.message);
    await assert.rejects(fp.call("POST", "/v1/sessions/s/wait", { timeout_ms: -9_500 }), unknown);
    await assert.rejects(fp.call("GET", "/v1/half"), { code: "ECONNRESET" });
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
