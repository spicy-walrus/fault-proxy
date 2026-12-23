# 0005 · TLS interception: Rama's rustls stack with our own certificate resolver

**Status:** accepted, 20 Dec 2026

**Context.** HTTP-level rules need TLS interception with leaf certificates issued per host from a CA the phone
trusts. Rama 0.5 supports CA-based issuance in its BoringSSL backend only; its rustls backend has dynamic
certificates but no CA issuer. BoringSSL means a heavier native build.

**Decision.** Use Rama's rustls TLS acceptor and HTTP server, and plug a `ResolvesServerCert` into the rustls
config that issues and caches leaves with rcgen: ECDSA P-256, SAN = SNI, `serverAuth`, 30-day validity (Apple
rejects long-lived server certificates). Forward non-matching requests with Rama's `EasyHttpWebClient`, which
verifies the real server's certificate. Crypto backend: aws-lc (needs `cmake` to build).

**Consequences.** Revisit when Rama's rustls backend gains a CA issuer, or if HTTP/3 interception needs the
BoringSSL path. fault-proxy creates its own CA per machine; phones fetch the certificate inside the tunnel.
A phone trusting another tool's CA (mitmproxy, Proxyman) doesn't trust ours — no check
finds that beforehand: `doctor` reports a refused certificate once an app has refused it.
