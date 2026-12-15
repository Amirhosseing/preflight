# syntax=docker/dockerfile:1

FROM golang:1.24-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/preflight ./cmd/preflight

FROM scratch
WORKDIR /github/workspace
COPY --from=build /out/preflight /usr/local/bin/preflight
ENTRYPOINT ["/usr/local/bin/preflight"]
