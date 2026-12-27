#!/bin/sh
# Runner prerequisites for the Linux matrix job (ubuntu-24.04). Nothing here is Boltex's:
#   xvfb, xauth       a virtual display for the GUI launch (xvfb-run)
#   dbus-x11          a session bus (dbus-run-session) for the WebKitGTK app
#   libfuse2t64       FUSE 2 runtime the AppImage type-2 runtime needs (Ubuntu 24.04 name)
#   libnss3-tools     certutil, to list the NSS trust db in leftover scans
#   p11-kit           `trust list`, to list the system trust anchors
#   gnome-keyring, libsecret-tools   a Secret Service for the app (see linux-run.sh)
# The .deb's own dependencies (webkit2gtk etc.) are pulled in by `apt-get install ./x.deb`.
set -eu
sudo apt-get update -qq
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  xvfb xauth dbus-x11 libfuse2t64 libnss3-tools p11-kit gnome-keyring libsecret-tools >/dev/null
echo "linux deps installed"
