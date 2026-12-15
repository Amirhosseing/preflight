# syntax=docker/dockerfile:1

FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/preflight ./cmd/preflight

FROM scratch
WORKDIR /github/workspace
COPY --from=build /out/preflight /usr/local/bin/preflight
ENTRYPOINT ["/usr/local/bin/preflight"]
