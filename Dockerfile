FROM golang:1.24-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/dlproxy ./cmd/dlproxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/dlproxy /dlproxy
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["/dlproxy", "healthcheck"]
ENTRYPOINT ["/dlproxy", "serve"]
