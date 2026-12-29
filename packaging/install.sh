#!/bin/sh
# FerroX per-user installer. Run from the unpacked release directory:
#   sh install.sh --user
set -eu

MODE="${1:---user}"
case "$MODE" in
    --user)
        PREFIX="${HOME:?}/.local"
        ;;
    --system)
        if [ "$(id -u)" -ne 0 ]; then
            echo "install.sh --system требует root. Для обычного пользователя используйте --user." >&2
            exit 1
        fi
        PREFIX="/usr/local"
        ;;
    *)
        echo "Использование: sh install.sh [--user|--system]" >&2
        exit 2
        ;;
esac

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install -d -m 755 "$PREFIX/bin"
install -m 755 "$HERE/ferrox" "$PREFIX/bin/ferrox"
install -d -m 755 "$PREFIX/share/applications" \
    "$PREFIX/share/icons/hicolor/512x512/apps"
install -m 644 "$HERE/io.ferrox.FerroX.desktop" \
    "$PREFIX/share/applications/io.ferrox.FerroX.desktop"
install -m 644 "$HERE/io.ferrox.FerroX.png" \
    "$PREFIX/share/icons/hicolor/512x512/apps/io.ferrox.FerroX.png"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$PREFIX/share/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t "$PREFIX/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "FerroX установлен: $PREFIX/bin/ferrox"
case ":${PATH:-}:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "Добавьте $PREFIX/bin в PATH, если его там ещё нет." ;;
esac
echo "Требуется системный OpenSSH 9.6+ (ssh, ssh-keygen, ssh-keyscan) для SSH/SFTP."
