FROM rust:1.100.1-alpine AS build
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/release/billing-rust /billing-rust
USER nonroot:nonroot
ENTRYPOINT ["/billing-rust"]
