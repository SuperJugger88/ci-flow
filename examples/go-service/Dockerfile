FROM golang:1.27-alpine AS build
ARG GOPROXY
ARG GOSUMDB
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/go-service .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/go-service /go-service
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/go-service"]
