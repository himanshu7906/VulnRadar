# Build: one static binary (pure-Go SQLite, no cgo).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /radar ./cmd/radar

# Run: distroless, non-root, ~40 MB image.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /radar /radar
ENV RADAR_DB_PATH=/data/radar.db
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/radar"]
