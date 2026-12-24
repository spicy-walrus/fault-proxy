# Your own dev container's image. The second line gives its terminal the commands: it needs glibc 2.39 or later, so Debian 13 or Ubuntu 24.04.
FROM mcr.microsoft.com/devcontainers/javascript-node:24-trixie
COPY --from=ghcr.io/spicy-walrus/zesty-fault-proxy:0.6.0 /usr/local/bin/zesty-fault-proxy /usr/local/bin/
