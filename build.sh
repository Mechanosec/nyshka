#!/bin/sh
# Builds static binaries for Linux into dist/.
set -eu
cd "$(dirname "$0")"
go test ./...
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "dist/nyshka-linux-$arch" .
done
ls -lh dist
