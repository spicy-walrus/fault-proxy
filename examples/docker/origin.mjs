// A tiny HTTPS shop: a page that loads items and sends an order. It counts the orders that really arrive.
import { readFileSync } from "node:fs";
import { createServer } from "node:https";

const page = `<!doctype html><title>Shop</title><p id="items">Loading</p><button>Order</button><p id="order"></p><script>
fetch("/api/items").then(async (r) => { items.textContent = r.ok ? (await r.json()).join(", ") : "Could not load items (" + r.status + ")"; });
document.querySelector("button").onclick = async () => { order.textContent = "Order: " + (await fetch("/api/orders", { method: "POST" })).status; };
</script>`;
let orders = 0;

createServer({ key: readFileSync("/tmp/key.pem"), cert: readFileSync("/cert/cert.pem") }, (req, res) => {
  const json = (status, value) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
  if (req.url === "/api/items") return json(200, ["apples", "pears"]);
  if (req.url === "/api/orders" && req.method === "POST") return json(201, { orders: ++orders });
  if (req.url === "/api/orders") return json(200, { orders });
  res.writeHead(200, { "content-type": "text/html" }).end(page);
}).listen(443);
