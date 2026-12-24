# zesty-fault-proxy for CI and services in containers: docs/containers.md. The CA and the control secret are made at first
# start in the /data volume, never in the image.
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake make libclang-dev && rm -rf /var/lib/apt/lists/*
# Writes the list of crates into the program: docs/install.md.
RUN cargo install cargo-auditable --version 0.7.8 --locked
WORKDIR /src
COPY . .
RUN cargo auditable build --release --locked && mkdir /data /out \
    && cp target/release/zesty-fault-proxy /out/ && ln -s zesty-fault-proxy /out/fault-proxy # old name, until 0.8

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /out/ /usr/local/bin/
# An empty volume takes this folder's owner, so the non-root user can write to it.
COPY --from=build --chown=nonroot:nonroot --chmod=700 /data /data
ENV FAULT_PROXY_HOME=/data
VOLUME /data
STOPSIGNAL SIGINT
HEALTHCHECK --interval=2s --timeout=5s --retries=15 CMD ["zesty-fault-proxy", "status"]
ENTRYPOINT ["zesty-fault-proxy"]
CMD ["serve"]
