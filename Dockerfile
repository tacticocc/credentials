FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p credentials-gateway -p credentials-injector

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# The upstream HTTPS client verifies against the system trust store.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# The data directory exists before VOLUME so a new named volume starts out
# owned by the runtime user instead of root.
RUN useradd --create-home --uid 10001 credentials \
    && install -d -o 10001 -g 10001 -m 0700 /var/credentials /var/injector
COPY --from=build /src/target/release/credentials-gateway /usr/local/bin/credentials-gateway
COPY --from=build /src/target/release/credentials-injector /usr/local/bin/credentials-injector
USER credentials
VOLUME ["/var/credentials"]
EXPOSE 8443
ENTRYPOINT ["credentials-gateway"]
