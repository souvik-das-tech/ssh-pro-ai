# SSH Pro AI as a web service: docker run -p 8080:8080 -e SSHPRO_TOKEN=... -v sshpro-data:/data ...
# then open http://<server-ip>:8080 and sign in with the token.

# ---- build ----
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs sshpro.ico ./
COPY src ./src
COPY web ./web
RUN cargo build --release --locked

# ---- run ----
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --uid 10001 sshpro \
 && mkdir /data && chown sshpro /data
COPY --from=build /src/target/release/sshpro /usr/local/bin/sshpro

USER sshpro
ENV SSHPRO_DATA_DIR=/data \
    SSHPRO_HOST=0.0.0.0 \
    SSHPRO_PORT=8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD curl -fsS "http://127.0.0.1:${SSHPRO_PORT}/healthz" || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "sshpro"]
CMD ["--serve"]
