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
for dir in "${XDG_CONFIG_HOME:-$HOME/.config}/nyshka" "${XDG_DATA_HOME:-$HOME/.local/share}/nyshka"; do
	if [[ -d "$dir" ]]; then
		echo "Ключі, налаштування або історія лишилися тут, видали папку сам, якщо не потрібна: $dir"
	fi
done
