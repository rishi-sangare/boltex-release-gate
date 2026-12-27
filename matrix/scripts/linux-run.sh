#!/bin/bash
# Run a command (the matrix) inside one D-Bus session bus with an unlocked
# gnome-keyring, so the app has a Secret Service to keep its credentials in, the way a
# desktop session would. The keyring and its password are throwaway (not a secret).
# Prints only whether the Secret Service works, and why not if it does not.
set -u
exec dbus-run-session -- bash -c '
  mkdir -p "$HOME/.local/share/keyrings"
  eval "$(printf "matrix-throwaway\n" | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)" || true
  eval "$(gnome-keyring-daemon --start --components=secrets 2>/dev/null)" || true
  sleep 1
  err=$( { printf x | secret-tool store --label=matrix-probe matrix-probe 1 && secret-tool clear matrix-probe 1; } 2>&1 )
  if [ $? -eq 0 ]; then export MATRIX_SECRET_SERVICE=yes; else export MATRIX_SECRET_SERVICE=no; fi
  echo "[matrix] secret service available: $MATRIX_SECRET_SERVICE ${err:+($err)}"
  exec "$@"' _ "$@"
