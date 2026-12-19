# Security policy

fault-proxy intercepts TLS on purpose. Please report anything that lets it do more than its spec says —
decrypting hosts that are not targets, reaching the control API or MCP server from another machine,
leaking the CA private key or the control secret, logging redacted values, or changing a device setting
without journaling it.

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please don't open
a public issue for a security problem.

The project is at the specification stage; there is no released code yet.
