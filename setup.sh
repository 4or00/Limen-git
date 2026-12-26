#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -eq 0 ]; then
    echo "error: run setup.sh as a normal user, not as root" >&2
    exit 1
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SOURCE="$SCRIPT_DIR/limen.sh"
if [ ! -f "$SOURCE" ]; then
    echo "error: limen.sh not found next to setup.sh: $SOURCE" >&2
    exit 1
fi

PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="$PREFIX/bin"
LIMEN_SH="$BINDIR/limen.sh"
TARGET="$BINDIR/limen-git"
GIT_LIMEN="$BINDIR/git-limen"

if command -v pacman >/dev/null 2>&1; then
    MISSING=""
    for pkg in python git openssh openssl; do
        if ! pacman -Q "$pkg" >/dev/null 2>&1; then
            if [ -z "$MISSING" ]; then
                MISSING="$pkg"
            else
                MISSING="$MISSING $pkg"
            fi
        fi
    done

    if [ -n "$MISSING" ]; then
        ELEVATE="${SUDO:-}"
        if [ -z "$ELEVATE" ]; then
            if command -v sudo >/dev/null 2>&1; then
                ELEVATE="sudo"
            elif command -v doas >/dev/null 2>&1; then
                ELEVATE="doas"
            else
                echo "error: missing packages: $MISSING, and neither sudo nor doas is available" >&2
                exit 1
            fi
        fi
        echo "Installing missing packages: $MISSING"
        $ELEVATE pacman -S --needed --noconfirm $MISSING
    fi
else
    echo "Note: pacman not found; skipping Arch package installation."
fi

for cmd in python3 git; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required command not found: $cmd" >&2
        exit 1
    fi
done

install -d "$BINDIR"
install -m 755 "$SOURCE" "$LIMEN_SH"

cat > "$TARGET" <<'WRAPPER'
#!/usr/bin/env sh
BIN_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$BIN_DIR/limen.sh" "$@"
WRAPPER
chmod 755 "$TARGET"
ln -sf limen-git "$GIT_LIMEN"

echo "Installed $LIMEN_SH and $TARGET and $GIT_LIMEN"

PATH_LINE="export PATH=\"$BINDIR:\$PATH\""
export PATH="$BINDIR:$PATH"
ADDED_RC=""
for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
    if [ -f "$rc" ] && ! grep -Fqx "$PATH_LINE" "$rc"; then
        printf '\n%s\n' "$PATH_LINE" >> "$rc"
        ADDED_RC="$ADDED_RC $rc"
    fi
done
if [ -n "$ADDED_RC" ]; then
    echo "Added $BINDIR to PATH in:$ADDED_RC"
fi

echo
"$TARGET" --onboard
echo
echo "limen-git is ready. It forwards to $LIMEN_SH."
echo "Open a new terminal if 'limen-git' is not found in your current shell."
echo "Next steps:"
echo "  limen-git --export ~/limen-key.export"
echo "  limen-git --load /path/to/limen-key.export"
echo "  limen-git clone git@github.com:user/repo.git"
echo "  limen-git push origin"
echo "  limen-git pull origin"
