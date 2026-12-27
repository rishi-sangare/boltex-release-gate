"""Public keys, read from each release's own published installer scripts.

install.sh / install-cli.sh (POSIX sh):
    BOLT_MINISIGN_PUBKEY="<b64>"
    BOLT_MINISIGN_KEY_LADDER="<b64>|<first>|<last>|<trust>\n..."   newest row first
    BOLT_RELEASE_SUMS_PUBKEY="<b64>"
install.ps1 / install-cli.ps1 (PowerShell):
    $BoltMinisignPubKey = "<b64>"
    $BoltMinisignKeyLadder = @( @{ Key = "<b64>"; First = ".."; Last = ".."; Forgeable = $true }, ... )
    $BoltReleaseSumsPubKey = "<b64>"

The scripts are read as text only. Nothing here runs them.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from gate import versions

from . import minisign as ms

PINNED_PATH = Path(__file__).with_name("pinned_keys.json")

_B64 = r"[A-Za-z0-9+/]{40,}={0,2}"


@dataclass
class LadderRow:
    key: str
    first: str
    last: str
    forgeable: bool

    def covers(self, version: str) -> bool:
        if versions.parse(version) < versions.parse(self.first):
            return False
        return not self.last or versions.parse(version) <= versions.parse(self.last)


@dataclass
class ScriptKeys:
    script: str
    updater_current: str | None = None
    ladder: list[LadderRow] = field(default_factory=list)
    release_sums: str | None = None
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "updater_current": self.updater_current,
            "ladder": [asdict(r) for r in self.ladder],
            "release_sums": self.release_sums,
        }


def parse_sh(text: str, script: str = "install.sh") -> ScriptKeys:
    out = ScriptKeys(script)
    m = re.search(rf'^BOLT_MINISIGN_PUBKEY="({_B64})"', text, re.M)
    out.updater_current = m.group(1) if m else None
    m = re.search(r'^BOLT_MINISIGN_KEY_LADDER="([^"]*)"', text, re.M | re.S)
    if m:
        for line in m.group(1).strip().splitlines():
            parts = line.strip().split("|")
            if len(parts) != 4:
                out.errors.append(f"ladder row with {len(parts)} fields: {line!r}")
                continue
            out.ladder.append(LadderRow(parts[0], parts[1], parts[2], parts[3] == "forgeable"))
    m = re.search(rf'^BOLT_RELEASE_SUMS_PUBKEY="({_B64})"', text, re.M)
    out.release_sums = m.group(1) if m else None
    for name, val in (("BOLT_MINISIGN_PUBKEY", out.updater_current), ("BOLT_RELEASE_SUMS_PUBKEY", out.release_sums)):
        if val is None:
            out.errors.append(f"{name} not found")
    if not out.ladder:
        out.errors.append("BOLT_MINISIGN_KEY_LADDER not found or empty")
    return out


def parse_ps1(text: str, script: str = "install.ps1") -> ScriptKeys:
    out = ScriptKeys(script)
    m = re.search(rf'^\$BoltMinisignPubKey\s*=\s*"({_B64})"', text, re.M)
    out.updater_current = m.group(1) if m else None
    m = re.search(r"^\$BoltMinisignKeyLadder\s*=\s*@\((.*?)^\)", text, re.M | re.S)
    if m:
        for row in re.finditer(
            rf'@\{{\s*Key\s*=\s*"({_B64})";\s*First\s*=\s*"([^"]*)";\s*Last\s*=\s*"([^"]*)";\s*Forgeable\s*=\s*\$(true|false)\s*\}}',
            m.group(1),
        ):
            out.ladder.append(LadderRow(row.group(1), row.group(2), row.group(3), row.group(4) == "true"))
    m = re.search(rf'^\$BoltReleaseSumsPubKey\s*=\s*"({_B64})"', text, re.M)
    out.release_sums = m.group(1) if m else None
    if out.updater_current is None:
        out.errors.append("$BoltMinisignPubKey not found")
    if out.release_sums is None:
        out.errors.append("$BoltReleaseSumsPubKey not found")
    if not out.ladder:
        out.errors.append("$BoltMinisignKeyLadder not found or empty")
    return out


def parse(script: str, text: str) -> ScriptKeys:
    return parse_ps1(text, script) if script.endswith(".ps1") else parse_sh(text, script)


def claimed_key_ids(text: str) -> set[str]:
    """16-hex-digit key ids the script's own comments name (e.g. ECBE99BEEDBDE572)."""
    return set(re.findall(r"\b([0-9A-F]{16})\b", text))


def key_id(b64: str) -> str:
    return ms.PublicKey.parse(b64).key_id_hex


def updater_keys_for(sk: ScriptKeys, version: str) -> list[LadderRow]:
    """Ladder rows whose window covers `version`, newest first (as install.sh does)."""
    return [r for r in sk.ladder if r.covers(version)]


def all_named_keys(sk: ScriptKeys) -> dict[str, ms.PublicKey]:
    """{label: PublicKey} for every key a script carries, for identifying a signer by key id."""
    out: dict[str, ms.PublicKey] = {}
    if sk.release_sums:
        out["release-sums"] = ms.PublicKey.parse(sk.release_sums)
    for i, r in enumerate(sk.ladder):
        label = "updater-current" if i == 0 else f"updater-retired-{r.first}..{r.last}"
        out[label] = ms.PublicKey.parse(r.key)
    return out


def load_pinned() -> dict | None:
    if PINNED_PATH.exists():
        return json.loads(PINNED_PATH.read_text())
    return None


def save_pinned(version: str, sk: ScriptKeys) -> dict:
    doc = {
        "first_seen_version": version,
        "source": f"{sk.script} as published in release {version}",
        "updater_current": sk.updater_current,
        "updater_current_key_id": key_id(sk.updater_current) if sk.updater_current else None,
        "ladder": [asdict(r) | {"key_id": key_id(r.key)} for r in sk.ladder],
        "release_sums": sk.release_sums,
        "release_sums_key_id": key_id(sk.release_sums) if sk.release_sums else None,
    }
    PINNED_PATH.write_text(json.dumps(doc, indent=2) + "\n")
    return doc


def diff_against_pinned(pinned: dict, sk: ScriptKeys) -> list[str]:
    changes = []
    if sk.updater_current != pinned["updater_current"]:
        changes.append(f"updater current key changed: {pinned['updater_current_key_id']} -> "
                       f"{key_id(sk.updater_current) if sk.updater_current else None}")
    if sk.release_sums != pinned["release_sums"]:
        changes.append(f"release-sums key changed: {pinned['release_sums_key_id']} -> "
                       f"{key_id(sk.release_sums) if sk.release_sums else None}")
    old = [(r["key"], r["first"], r["last"], r["forgeable"]) for r in pinned["ladder"]]
    new = [(r.key, r.first, r.last, r.forgeable) for r in sk.ladder]
    if old != new:
        for row in new:
            if row not in old:
                changes.append(f"ladder row added or changed: {key_id(row[0])} {row[1]}..{row[2] or '(open)'}"
                               f"{' forgeable' if row[3] else ''}")
        for row in old:
            if row not in new:
                changes.append(f"ladder row removed or changed: {key_id(row[0])} {row[1]}..{row[2] or '(open)'}")
    return changes
