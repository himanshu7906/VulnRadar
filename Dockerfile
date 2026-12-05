# Build: one static binary (pure-Go SQLite, no cgo).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /radar ./cmd/radar
RUN mkdir /data

# Run: distroless, non-root, ~40 MB image.
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/himanshu7906/VulnRadar"
COPY --from=build /radar /radar
# A new volume copies this folder's owner, so the non-root user can write the database.
COPY --from=build --chown=65532:65532 /data /data
ENV RADAR_DB_PATH=/data/radar.db
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/radar"]
