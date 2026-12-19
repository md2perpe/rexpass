"""Errors and name matching shared by the vault file and the external backends."""
from __future__ import annotations


class VaultError(Exception):
    pass


class Locked(VaultError):
    """The store is locked and prompting is not allowed (exit code 3)."""


def resolve_name(names, query: str) -> str:
    """Exact name first, then a unique case-insensitive substring match."""
    names = list(names)
    if query in names:
        return query
    matches = [n for n in names if query.lower() in n.lower()]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise VaultError(f"No entry named '{query}'.")
    raise VaultError("Ambiguous name, matches: " + ", ".join(sorted(matches)))
