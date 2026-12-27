#!/bin/sh
# Installer tamper test. Runs INSIDE a throwaway container as root, with no network.
#   $1 script under test (install.sh | install-cli.sh)    $2 version
#   /release  ro: that release's assets (shared cache)    /tools ro: upstream minisign tarball
#   /out      rw: logs and one JSON line per case
set -u
SCRIPT="$1"; V="$2"; PORT=18560
case "$SCRIPT" in
  install.sh)     ASSET="Bolt-Enterprise-${V}-x86_64-unknown-linux-gnu.deb" ;;
  install-cli.sh) ASSET="bolt-cli-${V}-x86_64-unknown-linux-gnu" ;;
  *) echo "unknown script $SCRIPT" >&2; exit 2 ;;
esac
cp /harness/sudo-shim /usr/local/bin/sudo
chmod 755 /usr/local/bin/sudo

# A private CA and a certificate for github.com, made fresh for this run only.
P=/tmp/pki; mkdir -p $P
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=tamper-test CA" \
  -keyout $P/ca.key -out $P/ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=github.com" -keyout $P/srv.key -out $P/srv.csr 2>/dev/null
printf 'subjectAltName=DNS:github.com\n' > $P/ext
openssl x509 -req -in $P/srv.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -days 1 \
  -extfile $P/ext -out $P/srv.pem 2>/dev/null
chmod 644 $P/ca.pem

flip() { # flip the low bit of the byte in the middle of $1
  python3 -I - "$1" <<'PY'
import os, sys
p = sys.argv[1]; n = os.path.getsize(p); off = n // 2
with open(p, "r+b") as f:
    f.seek(off); b = f.read(1); f.seek(off); f.write(bytes([b[0] ^ 1]))
print(off)
PY
}

run_case() { # $1 case name
  CASE="$1"; M=/tmp/m-$CASE; D="$M/SparcleHQ/sparcle.app/releases/download/v${V}"
  rm -rf "$M"; mkdir -p "$D" "$M/jedisct1/minisign/releases/download/0.12"
  cp /tools/minisign-0.12-linux.tar.gz "$M/jedisct1/minisign/releases/download/0.12/"
  cp /release/SHA256SUMS /release/SHA256SUMS.minisig /release/"$ASSET" "$D/"
  [ -f /release/"$ASSET".sig ] && cp /release/"$ASSET".sig "$D/"
  OFF=""
  case "$CASE" in
    control) ;;
    tampered-asset) OFF=$(flip "$D/$ASSET") ;;
    tampered-asset-and-sums)
      # The attacker controls the mirror, so they also rewrite SHA256SUMS to match.
      OFF=$(flip "$D/$ASSET")
      NEW=$(sha256sum "$D/$ASSET" | cut -d' ' -f1)
      awk -v f="$ASSET" -v h="$NEW" '($2==f){$1=h} {print $1"  "$2}' /release/SHA256SUMS > "$D/SHA256SUMS" ;;
    withheld-sums-signature) rm -f "$D/SHA256SUMS.minisig" ;;
  esac
  python3 -I /harness/mirror.py "$M" $PORT $P/srv.pem $P/srv.key 2>"/out/$SCRIPT.$CASE.mirror.log" &
  MPID=$!
  H=/tmp/home-$CASE; rm -rf "$H"; mkdir -p "$H"
  # curl reads ~/.curlrc: send github.com to the mirror and trust only the test CA.
  printf 'connect-to = github.com:443:127.0.0.1:%s\ncacert = %s\n' $PORT $P/ca.pem > "$H/.curlrc"
  if [ "$SCRIPT" = "install-cli.sh" ] && [ "$CASE" = "control" ]; then
    # Stop the control run right after verification: ~/.local is a file, so the
    # installer cannot create ~/.local/bin and installs nothing.
    : > "$H/.local"; chmod 444 "$H/.local"
  fi
  chown -R tester "$H"
  # Wait for the mirror (python starts slowly under amd64 emulation), up to 30 s.
  i=0
  until curl -s --cacert $P/ca.pem --connect-to github.com:443:127.0.0.1:$PORT -o /dev/null \
      "https://github.com/SparcleHQ/sparcle.app/releases/download/v${V}/SHA256SUMS"; do
    i=$((i+1)); [ $i -ge 60 ] && break; sleep 0.5
  done
  LOG="/out/$SCRIPT.$CASE.log"; SL="/tmp/sudo-$CASE.log"; rm -f "$SL"; : > "$SL"; chmod 666 "$SL"
  T0=$(date +%s)
  # BOLT_VERBOSE=1: the installer puts its full log on the screen. `script` gives the
  # run a terminal, because install.sh reads /dev/tty for sudo.
  printf 'cd %s && HOME=%s SHIM_LOG=%s BOLT_VERSION=%s BOLT_VERBOSE=1 BOLT_NO_PROGRESS=1 timeout 900 sh /release/%s; echo "HARNESS_EXIT=$?"\n' \
    "$H" "$H" "$SL" "$V" "$SCRIPT" > "/tmp/run-$CASE.sh"
  chmod 644 "/tmp/run-$CASE.sh"
  su tester -s /bin/sh -c "script -qec 'sh /tmp/run-$CASE.sh' /dev/null" > "$LOG" 2>&1 < /dev/null
  RC=$(sed -n 's/.*HARNESS_EXIT=\([0-9]*\).*/\1/p' "$LOG" | tail -1); RC=${RC:-255}
  T1=$(date +%s)
  kill $MPID 2>/dev/null; wait $MPID 2>/dev/null
  # What reached the disk under the tester's home and what the installer tried to do.
  INSTALLED_CLI=no; [ -e "$H/.local/bin/bolt-cli" ] && INSTALLED_CLI=yes
  DPKG_TRIED=no; grep -q 'dpkg -i' "$SL" && DPKG_TRIED=yes
  CACHED=$(find "$H/.cache/bolt-installer" -name "$ASSET" 2>/dev/null | head -1)
  LEFT=no; [ -n "$CACHED" ] && LEFT=yes
  VERIFIED=no; grep -q "Verified ${ASSET}" "$LOG" && VERIFIED=yes
  SUMSFAIL=no; grep -q 'Integrity check FAILED' "$LOG" && SUMSFAIL=yes
  SIGFAIL=no; grep -q 'Signature verification FAILED' "$LOG" && SIGFAIL=yes
  REFUSED=no; grep -q 'Refusing to install' "$LOG" && REFUSED=yes
  # The installer could not start its signature checker (seen intermittently under
  # amd64 emulation on an arm64 Mac). That says nothing about the release, so the
  # case is run again (see the loop below) and every attempt is recorded.
  VUNAVAIL=no; grep -q 'no signature checker could be run' "$LOG" && VUNAVAIL=yes
  # Same for a run where nothing reached the mirror (it was not up yet).
  grep -q '"GET ' "/out/$SCRIPT.$CASE.mirror.log" 2>/dev/null || VUNAVAIL=yes
  cp "$H"/.local/state/bolt/install-*.log "/out/$SCRIPT.$CASE.details.log" 2>/dev/null || true
  # Got past verification to the install step (which the test then blocks).
  REACHED=no
  [ "$DPKG_TRIED" = yes ] && REACHED=yes
  grep -q 'package could not be installed' "$LOG" && REACHED=yes
  grep -q "cannot create directory '$H/.local'" "$LOG" && REACHED=yes
  printf '{"script":"%s","case":"%s","asset":"%s","flipped_offset":"%s","exit":%s,"seconds":%s,"verified_line":"%s","checksum_failed_line":"%s","signature_failed_line":"%s","refused_line":"%s","reached_install_step":"%s","dpkg_install_attempted":"%s","cli_installed":"%s","download_left_in_cache":"%s","sudo_calls":%s,"verifier_unavailable":"%s","attempt":%s}\n' \
    "$SCRIPT" "$CASE" "$ASSET" "$OFF" "$RC" "$((T1-T0))" "$VERIFIED" "$SUMSFAIL" "$SIGFAIL" "$REFUSED" "$REACHED" \
    "$DPKG_TRIED" "$INSTALLED_CLI" "$LEFT" "$(wc -l < "$SL" | tr -d ' ')" "$VUNAVAIL" "$ATTEMPT" >> /out/cases.jsonl
}

for c in ${CASES:-control tampered-asset tampered-asset-and-sums withheld-sums-signature}; do
  ATTEMPT=1; run_case "$c"
  # The control serves only genuine files, so a signature failure there is the
  # emulated minisign misbehaving (seen on arm64 hosts), not the release: retry it too.
  while [ "$ATTEMPT" -lt 3 ] && { [ "$VUNAVAIL" = yes ] || { [ "$c" = control ] && [ "$SIGFAIL" = yes ]; }; }; do
    ATTEMPT=$((ATTEMPT+1)); run_case "$c"
  done
done

# Second opinion on the signatures, with the official minisign 0.12 binary.
mkdir -p /tmp/ms && tar -xzf /tools/minisign-0.12-linux.tar.gz -C /tmp/ms
MSB=/tmp/ms/minisign-linux/x86_64/minisign
SUMS_KEY=$(sed -n 's/^BOLT_RELEASE_SUMS_PUBKEY="\(.*\)"$/\1/p' /release/install.sh)
UPD_KEY=$(sed -n 's/^BOLT_MINISIGN_PUBKEY="\(.*\)"$/\1/p' /release/install.sh)
# ms <out> <args...>: run it, again up to twice if it crashed (exit >= 128, seen under emulation).
ms() {
  o="$1"; shift; n=0
  while :; do "$MSB" "$@" > "$o" 2>&1; r=$?; n=$((n+1)); [ $r -lt 128 ] || [ $n -ge 3 ] && break; done
  return $r
}
ms /out/minisign.SHA256SUMS.txt -V -P "$SUMS_KEY" -m /release/SHA256SUMS -x /release/SHA256SUMS.minisig
echo "{\"minisign_official\":\"SHA256SUMS.minisig\",\"exit\":$?}" >> /out/cases.jsonl
if [ -f /release/"$ASSET".sig ]; then
  base64 -d /release/"$ASSET".sig > /tmp/asset.minisig
  ms /out/minisign.asset.txt -V -P "$UPD_KEY" -m /release/"$ASSET" -x /tmp/asset.minisig
  echo "{\"minisign_official\":\"$ASSET.sig\",\"exit\":$?}" >> /out/cases.jsonl
fi
for s in /release/*.minisig; do
  t="${s%.minisig}"; [ "$t" = /release/SHA256SUMS ] && continue
  ms /dev/null -V -P "$SUMS_KEY" -m "$t" -x "$s"
  echo "{\"minisign_official\":\"$(basename "$s")\",\"exit\":$?}" >> /out/cases.jsonl
done
