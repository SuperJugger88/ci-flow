FROM rust:1.100.1-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/release/rust-service /rust-service
USER nonroot:nonroot
ENTRYPOINT ["/rust-service"]
