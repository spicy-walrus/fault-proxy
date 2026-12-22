# fault-proxy for CI and services in containers: docs/containers.md. The CA and the control secret are made at first
# start in the /data volume, never in the image.
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake make libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN CARGO_PROFILE_RELEASE_STRIP=true cargo build --release --locked --bin fault-proxy && mkdir /data

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /src/target/release/fault-proxy /usr/local/bin/
# An empty volume takes this folder's owner, so the non-root user can write to it.
COPY --from=build --chown=nonroot:nonroot --chmod=700 /data /data
ENV FAULT_PROXY_HOME=/data
VOLUME /data
# serve stops on SIGINT only; as PID 1 it would ignore Docker's SIGTERM and be killed after 10 s.
STOPSIGNAL SIGINT
HEALTHCHECK --interval=2s --timeout=5s --retries=15 CMD ["fault-proxy", "status"]
ENTRYPOINT ["fault-proxy"]
CMD ["serve"]
