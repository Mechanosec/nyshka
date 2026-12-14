#!/usr/bin/env bash
# Installs nyshka for the current user. Builds from source when Go is available,
# otherwise uses a ready binary from dist/ or from this folder.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
target="$HOME/.local/bin/nyshka"

case "$(uname -m)" in
	x86_64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "Непідтримувана архітектура: $(uname -m)" >&2; exit 1 ;;
esac

name="nyshka-linux-$arch"
if [[ -f go.mod ]] && command -v go >/dev/null; then
	echo "Збираю з коду…"
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "dist/$name" .
	binary="dist/$name"
elif [[ -f "dist/$name" ]]; then
	binary="dist/$name"
elif [[ -f "$name" ]]; then
	binary="$name"
else
	echo "Немає ні Go, ні готового файлу $name. Постав Go або поклади файл поруч зі скриптом." >&2
	exit 1
fi

install -Dm755 "$binary" "$target"
echo "Встановлено: $target"

if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
	echo "Папки ~/.local/bin немає в PATH. Додай у ~/.bashrc або ~/.zshrc рядок:"
	echo '  export PATH="$HOME/.local/bin:$PATH"'
fi
