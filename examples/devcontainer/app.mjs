// Stands in for your app: one read and one write to its API.
const url = "https://api.example.com/v1/bills";
for (const method of ["GET", "POST"]) console.log(method, await fetch(url, { method }).then((res) => res.status, (e) => e.cause?.code ?? e.message));
