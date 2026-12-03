# Chimera container image (#43): chimera-sensor (entrypoint) and chimera-ship, on a minimal distroless base with no
# shell or package manager, running as a non-root user and designed for a read-only root filesystem.
# Build from the repository root (CI builds it and never pushes it anywhere; publishing is an owner decision):
#   docker build -f packaging/container/Dockerfile --build-arg CHIMERA_BUILD_COMMIT=$(git rev-parse HEAD) -t chimera .
# Run: see docs/DEPLOYMENT.md, "Container".
#
# Base images are pinned by digest (the tag is in the comment); bump both deliberately and together.

# rust:1.100.1-slim-bookworm
FROM docker.io/library/rust@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
# Use the image's toolchain instead of letting rust-toolchain.toml download "stable".
ENV RUSTUP_TOOLCHAIN=1.100.1 \
    CARGO_TERM_COLOR=never
ARG CHIMERA_BUILD_COMMIT=unknown
WORKDIR /src
COPY . .
RUN CHIMERA_BUILD_COMMIT="${CHIMERA_BUILD_COMMIT}" \
    cargo build --release --locked -p chimera-sensor -p chimera-ship \
 && mkdir -p /out/state /out/spool \
 && cp target/release/chimera-sensor target/release/chimera-ship /out/

# gcr.io/distroless/cc-debian12:nonroot (glibc, libgcc, CA certificates; no shell; user nonroot, uid/gid 65532)
FROM gcr.io/distroless/cc-debian12@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /out/chimera-sensor /out/chimera-ship /usr/local/bin/
# The only writable paths: the sensor's state and spool, owned by the runtime user. Mount a volume here.
COPY --from=build --chown=65532:65532 --chmod=0750 /out/state /var/lib/chimera-sensor/state
COPY --from=build --chown=65532:65532 --chmod=0750 /out/spool /var/lib/chimera-sensor/spool
USER 65532:65532
VOLUME ["/var/lib/chimera-sensor"]
# Default decoy ports (Telnet, HTTP). Configuration is mounted read-only at /etc/chimera.
EXPOSE 2323 8080
ENTRYPOINT ["/usr/local/bin/chimera-sensor"]
CMD ["run", "--config", "/etc/chimera/chimera.toml", "--log-format", "json"]
