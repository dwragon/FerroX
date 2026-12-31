#!/usr/bin/env bash
# Package an already-built Linux binary. Run on Linux (CI does this).
# Usage: scripts/package-linux.sh [target-triple]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)"
TRIPLE="${1:-x86_64-unknown-linux-gnu}"
BIN="${FERROX_BIN:-$ROOT/target/$TRIPLE/release/ferrox}"
NAME="ferrox-$VERSION-$TRIPLE"
STAGE="$ROOT/dist/$NAME"

if [ ! -x "$BIN" ]; then
    echo "Не найден исполняемый файл: $BIN" >&2
    exit 1
fi

rm -rf "$STAGE"
mkdir -p "$STAGE"
install -m 755 "$BIN" "$STAGE/ferrox"
install -m 755 "$ROOT/packaging/install.sh" "$STAGE/install.sh"
install -m 644 "$ROOT/packaging/io.ferrox.FerroX.desktop" "$STAGE/io.ferrox.FerroX.desktop"
install -m 644 "$ROOT/assets/icon.png" "$STAGE/io.ferrox.FerroX.png"
install -m 644 "$ROOT/README.md" "$ROOT/SECURITY.md" "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$STAGE/"
cp -R "$ROOT/docs" "$ROOT/examples" "$STAGE/"

tar -C "$ROOT/dist" -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"
(cd "$ROOT/dist" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "Готово: dist/$NAME.tar.gz"
