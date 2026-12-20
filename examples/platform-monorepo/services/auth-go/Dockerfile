FROM golang:1.27-alpine AS build
ARG GOPROXY
ARG GOSUMDB
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/auth-go .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/auth-go /auth-go
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/auth-go"]
