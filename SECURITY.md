# Security policy

fault-proxy intercepts TLS on purpose. Please report anything that lets it do more than its spec says —
decrypting hosts that are not targets, reaching the control API or MCP server from another machine,
leaking the CA private key or the control secret, logging redacted values, or changing a device setting
without journaling it.

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please don't open
a public issue for a security problem.

Supported: the latest release (binaries on the Releases page, each with a SHA-256 sum) and `main`. Fixes go
into `main` and the next release; older releases don't get backports while the project is at 0.x.
