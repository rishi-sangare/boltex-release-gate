from __future__ import annotations


def parse(v: str) -> tuple[int, ...]:
    """'v1.0.12' or '1.0.12' -> (1, 0, 12). Non-numeric parts sort as 0."""
    v = v.strip().lstrip("v")
    out = []
    for part in v.split("."):
        num = "".join(ch for ch in part if ch.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out)


def key(v: str) -> tuple[int, ...]:
    return parse(v)


def ge(a: str, b: str) -> bool:
    return parse(a) >= parse(b)
