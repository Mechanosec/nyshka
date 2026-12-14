#!/usr/bin/env bash
# Removes the installed nyshka command. Source code and saved reports stay.
set -euo pipefail
target="$HOME/.local/bin/nyshka"

if [[ ! -e "$target" ]]; then
	echo "nyshka не встановлено: $target не існує"
	exit 0
fi
rm -- "$target"
echo "Видалено: $target"
echo "Код проєкту та збережені звіти залишилися."
