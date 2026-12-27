# LEARN.md: the concepts behind this gate, in plain English

Every concept this gate relies on, in plain English. Each section says what the thing is, why
it matters for a product like Boltex, how this repo checks it, and the questions someone might
ask about it.

---

## 1. Checksums vs signatures

**Checksum (SHA-256).** A fingerprint of a file. Change one bit and the 64-hex-character
SHA-256 changes completely. Boltex publishes a `SHA256SUMS` file listing the fingerprint of
each installer.

What a checksum proves: the file you got is the same file the checksum describes. What it
does not prove: who made it. If an attacker can replace the installer on the download site,
they can usually replace `SHA256SUMS` next to it too. A checksum from the same place as the
download protects against corruption, not against tampering.

**Signature.** The publisher has a private key and publishes the matching public key. They
sign a file (or its hash) with the private key. Anyone with the public key can check the
signature, and nobody without the private key can make a valid one. So a signature proves
authenticity, as long as you got the public key from somewhere the attacker could not touch
(pinned in the app, in the installer, in your own notes from an earlier release).

That is why the gate pins the public keys it first saw (`checks/integrity/pinned_keys.json`)
and reports any change: a key that silently changes between releases is exactly what an
attacker who controls the release page would do.

**Three independent hash sources in this repo:** the line in `SHA256SUMS`, GitHub's own
`digest` on each release asset (GitHub computes it on upload), and our own hash computed
while downloading. If all three agree and `SHA256SUMS` is signed by the pinned key, the file
is what Sparcle published.

**Interview question:** "If the SHA-256 matches, is the file safe?" No. It matches what the
publisher listed. Safety needs the list itself to be signed by a key you trust, and even then
it only proves origin, not that the code is free of bugs.

---

## 2. Minisign and Tauri updater signatures

**Ed25519** is a modern signature algorithm: 32-byte public keys, 64-byte signatures, fast,
no tricky parameters to get wrong.

**Minisign** (by Frank Denis) is a tiny file format and tool around Ed25519.

- A **public key** is base64 of: the 2 bytes `Ed`, an 8-byte key id, and the 32-byte Ed25519
  public key. That is why every minisign public key starts with `RW` (base64 of "Ed").
- A **signature file** (`.minisig`) has four lines:
  1. `untrusted comment: ...` (anyone can edit this, it is not covered by anything)
  2. base64 of: 2-byte algorithm, 8-byte key id, 64-byte signature
  3. `trusted comment: ...` (for example a timestamp and file name)
  4. base64 of a second 64-byte "global" signature over (line 2 signature + trusted comment)
- Algorithm `Ed` means the signature is over the raw file. Algorithm `ED` (prehashed) means it
  is over the BLAKE2b-512 hash of the file, which lets you verify a 200 MB file while streaming
  it. Modern minisign uses `ED`.

To verify properly you must check all of: the key id in the signature equals the key id of the
public key, the file signature is valid, and the global signature over the trusted comment is
valid. Skipping the last one means someone could change the trusted comment (say, the file
name or timestamp) without detection.

The gate implements this verification itself in Python (`checks/integrity/`) with PyNaCl,
so I can explain each byte, and tests it with signatures made from a throwaway key, including
tampered files, edited trusted comments and wrong key ids.

**Tauri updater signatures.** Boltex is a Tauri app. Tauri's updater uses minisign too: each
updater artifact has a `.sig` file whose content is the whole minisign signature file,
base64-encoded one more time. The app has the updater public key built in, downloads an
update, and refuses to install it unless the signature verifies. Boltex's own `install.sh`
publishes the key and a "key ladder": which key signed which version range, because they
rotated the updater key twice.

**Boltex uses two keys:** the updater key for `.sig` files and a separate release key for
`SHA256SUMS.minisig` and the extension `.minisig` files. Separating keys limits the damage if
one leaks.

**Interview questions:**
- "Why BLAKE2b and not SHA-256 for the prehash?" Minisign's format chose BLAKE2b-512; it is
  fast and secure. The gate computes both hashes in one download pass.
- "What happens if the updater key leaks?" An attacker who can also serve the update
  manifest could push a malicious update. That is why key rotation and pinning matter.

---

## 3. Sigstore (the `SHA256SUMS.sigstore.json` file)

Sigstore is a free public signing service. Instead of a long-lived private key, the signer
(a person, or a build job such as a GitHub Actions workflow) proves who it is with an **OIDC
token** (see section 9), gets a short-lived certificate from **Fulcio** that names that
identity, signs, and the signature is recorded in **Rekor**, a public append-only
transparency log. The `.sigstore.json` bundle carries the certificate, the signature and the
log proof.

What it adds: you can check not only "a valid key signed this" but "this named identity signed
this, and it is in a public log", so a quietly stolen key is much less useful. When the signer
is a CI workflow, the certificate also names the repository, workflow and commit, which is
called build provenance. The gate verifies the bundle and records which identity signed each
release, so a change of signer between releases shows up.

---

## 4. Updater manifests (`latest-enterprise-*.json`)

A Tauri app checks a small JSON file to learn if there is an update:

```json
{ "version": "1.0.12", "pub_date": "...", "notes": "...",
  "platforms": { "linux-x86_64": { "url": "...", "signature": "..." } } }
```

The app compares `version` with its own, downloads `url`, and checks `signature` with its
built-in key before installing.

What can go wrong, and what the gate checks for each release:
- `version` does not match the release (users never get the update, or get told about the
  wrong one);
- `url` points at a missing or wrong asset (update fails);
- `signature` in the manifest does not match the `.sig` published next to the asset, or does
  not verify (every user's update fails closed);
- `pub_date` in the future or before the previous release.

None of these need installs, so they run on every release within minutes.

---

## 5. SBOMs (CycloneDX)

A **Software Bill of Materials** is an ingredients list: every library in the product, with
version, licence and a package URL (`purl`, like `pkg:cargo/serde@1.0.200` or
`pkg:npm/react@18.3.1`). Boltex publishes a CycloneDX JSON SBOM (`bolt-<v>.cdx.json`) with
each release.

Why diff it between releases: a new dependency is new attack surface and new licence terms;
a big version jump can change behaviour; a dependency that disappears might mean a feature
was removed. When a new CVE is announced, an SBOM lets you answer "are we affected?" in
seconds. The gate diffs every consecutive pair (1.0.0 to 1.0.12) and records added, removed
and changed components and licences, counted by ecosystem.

**Interview question:** "Is an SBOM proof the product is safe?" No. It is a claim by the
vendor about what is inside. It is useful for tracking change and for vulnerability lookups,
and it is only as accurate as the tool that generated it.

---

## 6. macOS code signing, hardened runtime, notarization, Gatekeeper

- **Code signing (Developer ID).** Apple-issued certificate tied to a team id. Every
  executable inside the `.app` (the main binary, helpers, sidecars, extensions, embedded
  tools like PostgreSQL) should be signed. `codesign --verify --deep --strict` checks the
  whole bundle; `codesign -dvvv` shows the team id, certificate chain, timestamp and flags.
- **Hardened runtime.** A signing flag (`runtime`) that turns on protections: no injected
  libraries unless they are signed by the same team (library validation), no writable and
  executable memory, no `DYLD_*` environment variable tricks, no debugger attaching. Apps can
  relax specific protections with **entitlements** (for example
  `com.apple.security.cs.disable-library-validation`). Each relaxation should have a reason.
- **Notarization.** The developer uploads the app to Apple; Apple scans it and issues a
  ticket. **Stapling** attaches the ticket to the app or disk image so Gatekeeper can check it
  offline. `xcrun stapler validate` checks a stapled ticket.
- **Gatekeeper / `spctl`.** The macOS policy engine that decides whether a downloaded app may
  open. `spctl --assess --type execute -vvv` asks it the same question a user's Mac would and
  says "accepted, source=Notarized Developer ID" when all is well.

The gate mounts the `.dmg` read-only, never launches anything, runs these tools on every
Mach-O inside, and compares inner binary hashes with Sparcle's own `VIRUSTOTAL.md` list.
Black-box rule: these tools read signing metadata; nothing here disassembles code.

On Windows the equivalent is Authenticode (`Get-AuthenticodeSignature`), on Linux there is
no OS-level equivalent, which is why the minisign and SHA256SUMS layers matter most there.

---

## 7. Installers that verify what they download

`curl ... | sh` installers are convenient and risky: the script downloads a binary and runs
it. A good installer verifies the download before touching the system. Boltex's `install.sh`
has layers: SHA256SUMS, then minisign (it even fetches a pinned copy of the official minisign
tool if you do not have it), then on macOS `codesign` before replacing the app.

The gate tests that claim the only honest way: it serves the installer a tampered file (one
flipped byte) with the genuine checksums and signatures, in a throwaway container, and checks
the installer refuses before installing anything. A control run with the untampered file must
get past verification, otherwise "it refused" proves nothing.

---

## 8. DLP and masking

**Data Loss Prevention** means stopping sensitive data leaving where it should not. For an AI
workspace the risk is people pasting secrets (API keys, customer card numbers, private keys,
national ids) into AI chat sites. Boltex screens pastes, typing and uploads and can mask,
block or warn.

How detectors work: vendor prefixes (`ghp_`, `AKIA`, `sk_test_`), structure (JWT is three
base64url parts), checksums (Luhn for card numbers, mod-97 for IBANs, Verhoeff for Aadhaar),
entropy (random-looking strings), and context words ("password=", "BEGIN PRIVATE KEY").

How the gate measures it:
- A **corpus** of fake secrets by type, each embedded in realistic text (a bug report, a log
  line, a `.env` paste), plus text that must not be flagged (normal prose, UUIDs, git hashes,
  numbers that look like cards but fail Luhn). Generated at run time from a fixed seed, so it
  is reproducible and no secret-looking string is ever committed.
- Each item carries a **canary**, a unique marker, so when something arrives at the capture
  server we know exactly which item leaked.
- **Recall per type** = share of secrets of that type that did not arrive intact (masked,
  blocked or redacted). **False-positive rate** = share of must-not-flag items that were
  altered or blocked. Both matter: a DLP that blocks everything has perfect recall and is
  useless.
- Reported per type because "95% overall" can hide "0% for private keys".

Honest limits: the extension in CI is unpaired, and Sparcle's policy says unpaired or mocked
setups do not count for real findings. The real measurement is a paired run by a person on
their own machine, following `masking/RUNBOOK.md`. Until then, the extension's default mode
(warn) is measured: it warns on pastes and masks nothing, so its recall is 0 by design and the
number that matters there is how often it warned.

---

## 9. OIDC and OAuth2 (why the job asks about it)

**OAuth2** lets an app get permission to act for a user at another service without the
user's password (the "Sign in with Google, allow access to your calendar" flow). **OpenID
Connect (OIDC)** is a layer on top that adds identity: an **ID token** (a signed JWT) saying
who the user is. Enterprise products like Boltex let companies sign in with their identity
provider (Google, Microsoft Entra, Okta, Zoho) over OIDC, and **SCIM** provisions and removes
users automatically.

Testing OIDC means checking redirect URIs, `state` and PKCE (protection against stolen
authorization codes), token expiry, clock skew, logout, and what happens when the provider
is down. The 1.0.12 release notes say the Launcher decodes OIDC redirect URLs and flags PKCE
gaps; that is on the manual checklist, not tested here.

This repo does not test sign-in, SSO or SCIM: it would need accounts, and it is listed as not
covered in the README.

---

## 10. Egress capture and the air-gap claim

**Egress** = traffic leaving the machine. Three ways to see it, from easiest to strongest:

1. **Application-layer sink:** a local server that records every request it receives (our
   mock chat page). Shows exactly what content was sent to it, nothing about other traffic.
2. **Socket table polling** (`psutil.net_connections`, `lsof -i`): every few hundred
   milliseconds, list the open connections of the Boltex process tree. No root needed. Can
   miss very short connections between polls.
3. **Packet capture** (`tcpdump`, needs admin): sees every packet, including DNS lookups.

1.0.12 claims the Hard Air-Gap switch blocks outbound traffic "before DNS resolution". Only
packet capture can prove "no DNS query left": you watch port 53 (and known DNS-over-HTTPS
resolvers) while using the app with air-gap on. Socket polling can show no connections were
made, which is weaker. The gate says which method produced each result.

The **Local Egress Ledger** claims to list every outbound attempt, permitted or blocked, with
zero personal data. The gate is built to cross-check it once a ledger is exported from a
paired run: every connection the capture saw should appear in the ledger, and the ledger must
not contain the canaries, the machine's username, hostname or email. That run has not happened
yet, so these checks are manual today.

---

## 11. Test matrices, upgrade testing and measuring performance

A **test matrix** is the grid of combinations a release must work on: OS (macOS, Windows,
Linux) x package type (dmg, pkg, msi, exe, deb, AppImage) x path (fresh install, upgrade
from the previous version) x architecture. The full grid explodes quickly, so you choose the
combinations users actually take and the ones most likely to break (upgrades, not fresh
installs, are where data loss happens).

**N-1 to N upgrade:** install the previous release and start it, upgrade in place, check the
version changed and the data folder survived (file inventory before and after). Boltex release
notes promise "all data carries over". Creating real user content (a note, a setting) needs
the app's UI, so checking that content survives is a manual step; the gate does not write to
undocumented internal endpoints.

**Measuring cold start and idle resources:**
- Define the measurement before running it. Here cold start is "launch to first healthy
  response from the app's local API". The gate records two: the first launch right after a
  fresh install (that is the previous release, and it includes first-run setup) and the launch
  of the new release after the upgrade (that is the number reported for the new release).
- Idle RAM is the summed resident memory (RSS) of the whole process tree (main app plus
  sidecars like the API server and about 28 embedded PostgreSQL processes), sampled every 5
  seconds for 300 seconds, reported as mean and 95th percentile. Summing RSS counts shared
  memory once per process, so it can overstate real memory use substantially. It is still
  useful for comparing releases measured the same way.
- Compare only like with like: same runner type, same OS image. GitHub's shared runners are
  noisy: the Windows first launch took 40,984 ms, 20,406 ms and 39,155 ms in three runs. The
  claim tracker uses fixed floors (5% for idle RAM, 10% for idle CPU) until there are enough
  runs to measure the noise properly.
- Report the method next to every number. Sparcle's terms only allow publishing benchmarks
  with the method disclosed, and it is good practice anyway.

**Uninstall leftovers:** snapshot files, services, launch agents, URL handlers and trusted
root certificates and keychain or credential-store items before install and after uninstall,
and diff. Boltex's own `uninstall.sh` says the app can add local root certificates and
keychain items, so those are among the most important leftovers to check.

---

## 12. Black-box testing and responsible disclosure

**Black-box** means testing only through what is shipped and its public behaviour: install
it, run it, read its published files and signing metadata. No decompiling, disassembling or
patching, which Sparcle's terms forbid and which this repo never does.

**Coordinated disclosure:** if something security-relevant turns up, it is not published.
It is reproduced by me personally on the latest release, recorded, and sent privately to
Sparcle's security contact, and only made public (if at all) after they fix it. The repo
enforces this in code: a check marked sensitive is written only to the git-ignored `private/`
folder and left out of the public results entirely.

---

## 13. Keeping security details out of public CI logs

GitHub Actions logs and artifacts of a public repo can be read by anyone. A release gate that
finds something security-relevant on a runner must not print it there. This repo handles it
in three layers:

1. Suites never print details of a sensitive check, only a count.
2. A check marked sensitive is left out of the public result file completely (no placeholder,
   since even a placeholder's position or status can give the issue away), and a scrub step
   removes any that slip through before CI commits results.
3. The runner encrypts its private folder to a public key with a libsodium **sealed box**
   (X25519 key agreement plus XSalsa20-Poly1305) and uploads only the ciphertext, kept for one
   day. Only the private key on the maintainer's machine can open it (`uv run gate unseal`).
   That is how a result found on a macOS runner reaches a person who can reproduce it, without
   ever being readable in the repo.
4. Side channels count too. If only some jobs upload a sealed file, or a log says "1 sensitive
   check", an outsider learns which platform had a problem without reading anything. So every
   job uploads one blob of the same name and padded size, and logs show only the public counts.
