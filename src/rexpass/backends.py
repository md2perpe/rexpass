"""External password stores that rexpass can use instead of its own encrypted vault file.

`pass`      the standard unix password manager (GPG files under ~/.password-store)
`keychain`  the macOS keychain, through the `security` command

These stores do their own locking (gpg-agent, macOS), so rexpass has no master password and no
agent of its own for them. Every backend offers the same small interface:

    names() / list(probe)   entry names (and what is cheaply known about them, never passwords)
    read(name)              the full entry
    write(name, entry)      create or overwrite
    delete(name)
    unlock(ask) / lock() / status()
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from .errors import Locked, VaultError, resolve_name

ENTRY_KEYS = ("username", "password", "url", "notes", "updated")


def blank(**kw) -> dict:
    e = {k: "" for k in ENTRY_KEYS}
    e.update(kw)
    return e


def _first_line(text: str, fallback: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return fallback


class Backend:
    name = "?"

    def names(self) -> list[str]:
        raise NotImplementedError

    def list(self, probe: bool = False) -> dict:
        """name -> public fields (no password). With `probe`, raise Locked if the store is locked."""
        return {n: blank() for n in self.names()}

    def exists(self, name: str) -> bool:
        return name in self.names()

    def resolve(self, query: str) -> str:
        if self.exists(query):
            return query
        return resolve_name(self.names(), query)

    def read(self, name: str) -> dict:
        raise NotImplementedError

    def write(self, name: str, entry: dict) -> None:
        raise NotImplementedError

    def delete(self, name: str) -> None:
        raise NotImplementedError

    def check_name(self, name: str) -> None:
        if not name or name != name.strip() or "\n" in name or "\r" in name or "\0" in name:
            raise VaultError(f"Invalid entry name: {name!r}")

    # locking: the default is a store that manages this itself
    def unlock(self, ask) -> str:
        return "Nothing to unlock: this store is managed outside rexpass."

    def lock(self) -> str:
        return "Not unlocked: this store is managed outside rexpass."

    def status(self) -> tuple[bool, str]:
        return True, "unlocked (managed outside rexpass)"


# --------------------------------------------------------------------------- pass


class PassBackend(Backend):
    """The `pass` password store.

    File format of an entry (the usual convention): the first line is the password; then optional
    `username: …` and `url: …` lines; everything else is notes and is kept as it is.
    """

    name = "pass"
    USER_RE = re.compile(r"^\s*(?:username|user|login)\s*:\s*(.*?)\s*$", re.I)
    URL_RE = re.compile(r"^\s*(?:url|website|site|link)\s*:\s*(.*?)\s*$", re.I)

    def __init__(self, interactive: bool = True):
        # Not interactive (rexpass --agent-only): gpg must never pop up a passphrase prompt.
        self.interactive = interactive
        self.store = Path(os.environ.get("PASSWORD_STORE_DIR") or "~/.password-store").expanduser()

    # -- plumbing
    def _pass(self, args, stdin: bytes | None = None) -> subprocess.CompletedProcess:
        exe = shutil.which("pass")
        if not exe:
            raise VaultError("`pass` was not found in PATH. Install it from https://www.passwordstore.org/")
        env = dict(os.environ)
        if not self.interactive:
            opts = env.get("PASSWORD_STORE_GPG_OPTS", "")
            env["PASSWORD_STORE_GPG_OPTS"] = (opts + " --pinentry-mode error").strip()
        return subprocess.run([exe, *args], input=stdin, capture_output=True, env=env)

    @staticmethod
    def _locked(stderr: str) -> bool:
        low = stderr.lower()
        return "pinentry" in low or "passphrase" in low

    def _fail(self, r, what: str) -> VaultError:
        err = r.stderr.decode(errors="replace")
        if not self.interactive and self._locked(err):
            return Locked("The password store is locked. Run `rexpass unlock` in a terminal.")
        return VaultError(f"{what}: {_first_line(err, 'pass failed')}")

    # -- entries
    def names(self) -> list[str]:
        if not self.store.is_dir():
            return []
        out = []
        for p in self.store.rglob("*.gpg"):
            rel = p.relative_to(self.store)
            if any(part.startswith(".") for part in rel.parts):
                continue  # .git, .extensions, …
            out.append(rel.with_suffix("").as_posix())
        return sorted(out)

    def exists(self, name: str) -> bool:
        return (self.store / (name + ".gpg")).is_file() and not name.startswith(".")

    def list(self, probe: bool = False) -> dict:
        names = self.names()
        if probe and names:
            self.read(names[0])  # raises Locked if gpg would have to ask for the passphrase
        return {n: blank() for n in names}

    def read(self, name: str) -> dict:
        r = self._pass(["show", "--", name])
        if r.returncode != 0:
            raise self._fail(r, f"Could not read '{name}'")
        return self.parse(r.stdout.decode(errors="replace"))

    @classmethod
    def parse(cls, text: str) -> dict:
        lines = text.replace("\r\n", "\n").split("\n")
        e = blank(password=lines[0] if lines else "")
        notes = []
        for line in lines[1:]:
            m = cls.USER_RE.match(line)
            if m and not e["username"]:
                e["username"] = m.group(1)
                continue
            m = cls.URL_RE.match(line)
            if m and not e["url"]:
                e["url"] = m.group(1)
                continue
            notes.append(line)
        e["notes"] = "\n".join(notes).strip("\n")
        return e

    @staticmethod
    def dump(entry: dict) -> str:
        if "\n" in entry["password"] or "\r" in entry["password"]:
            raise VaultError("pass cannot store a password that contains a line break.")
        for k in ("username", "url"):
            if "\n" in entry.get(k, "") or "\r" in entry.get(k, ""):
                raise VaultError(f"The {k} cannot contain a line break.")
        out = [entry["password"]]
        if entry.get("username"):
            out.append("username: " + entry["username"])
        if entry.get("url"):
            out.append("url: " + entry["url"])
        if entry.get("notes"):
            out.append(entry["notes"])
        return "\n".join(out) + "\n"

    def check_name(self, name: str) -> None:
        super().check_name(name)
        parts = name.split("/")
        if name.startswith("/") or name.endswith("/") or any(p in ("", ".", "..") for p in parts) \
                or any(p.startswith(".") for p in parts):
            raise VaultError(f"Invalid entry name for pass: {name!r}")

    def write(self, name: str, entry: dict) -> None:
        self.check_name(name)
        r = self._pass(["insert", "--multiline", "--force", "--", name], stdin=self.dump(entry).encode())
        if r.returncode != 0:
            raise self._fail(r, f"Could not save '{name}'")

    def delete(self, name: str) -> None:
        if not self.exists(name):
            raise VaultError(f"No entry named '{name}'.")
        r = self._pass(["rm", "--force", "--", name])
        if r.returncode != 0:
            raise self._fail(r, f"Could not delete '{name}'")

    # -- locking: gpg-agent holds the passphrase
    def _probe_file(self) -> Path | None:
        names = self.names()
        return self.store / (names[0] + ".gpg") if names else None

    def unlock(self, ask) -> str:
        """Hand the GPG passphrase to gpg-agent (it caches it by its own rules)."""
        probe = self._probe_file()
        if probe is None:
            return "Nothing to unlock: the password store has no entries."
        gpg = shutil.which("gpg")
        if not gpg:
            raise VaultError("`gpg` was not found in PATH.")
        pw = ask("GPG passphrase (empty to use pinentry): ")
        if pw:
            cmd = [gpg, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "-d", str(probe)]
            r = subprocess.run(cmd, input=(pw + "\n").encode(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        else:
            r = subprocess.run([gpg, "--quiet", "-d", str(probe)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if r.returncode != 0:
            err = r.stderr.decode(errors="replace")
            raise VaultError("Wrong GPG passphrase." if "bad passphrase" in err.lower()
                             else f"Could not unlock: {_first_line(err, 'gpg failed')}")
        return "Unlocked. gpg-agent now holds the passphrase (its own timeout applies)."

    def lock(self) -> str:
        gpgconf = shutil.which("gpgconf")
        if not gpgconf:
            raise VaultError("`gpgconf` was not found in PATH.")
        r = subprocess.run([gpgconf, "--reload", "gpg-agent"], capture_output=True)
        if r.returncode != 0:
            raise VaultError("Could not reset gpg-agent: " + _first_line(r.stderr.decode(errors="replace"), "gpgconf failed"))
        return "Locked. gpg-agent has forgotten its cached passphrases."

    def status(self) -> tuple[bool, str]:
        try:
            PassBackend(interactive=False).list(probe=True)  # never let gpg ask just to answer "status"
        except Locked:
            return False, "locked"
        return True, "unlocked (gpg-agent has the passphrase)"


# --------------------------------------------------------------------------- macOS keychain


class KeychainBackend(Backend):
    """Generic passwords in a macOS keychain, through `security`.

    One item per entry: service `rexpass:NAME`, account `rexpass`, the password as the item's secret,
    and username/url/notes as JSON in its comment. Only items whose service starts with `rexpass:` are
    ever listed or touched. The keychain is the login keychain unless REXPASS_KEYCHAIN names another.

    Limitation: `security add-generic-password` takes the secret as an argument, so it is visible to
    other processes of the same user (ps) for a moment while it runs. Reading is not affected.
    """

    name = "keychain"
    PREFIX = "rexpass:"
    ACCOUNT = "rexpass"

    def __init__(self, interactive: bool = True):
        self.interactive = interactive
        self.keychain = os.environ.get("REXPASS_KEYCHAIN") or None

    def _security(self, args) -> subprocess.CompletedProcess:
        exe = shutil.which("security")
        if not exe:
            raise VaultError("`security` was not found: the keychain backend only works on macOS.")
        cmd = [exe, *args] + ([self.keychain] if self.keychain else [])
        return subprocess.run(cmd, capture_output=True)

    @classmethod
    def _service(cls, name: str) -> str:
        return cls.PREFIX + name

    @staticmethod
    def _attr(block: str, key: str) -> str | None:
        """An attribute from `security`'s listing: "key"<blob>="text" or "key"<blob>=0xHEX  "…"."""
        m = re.search(r'^\s*"%s"<blob>=(?:<NULL>|0x([0-9A-Fa-f]+)(?:\s.*)?|"(.*)")\s*$' % re.escape(key), block, re.M)
        if not m:
            return None
        if m.group(1):
            return bytes.fromhex(m.group(1)).decode("utf-8", "replace")
        return m.group(2)

    @staticmethod
    def _meta(comment: str | None) -> dict:
        try:
            d = json.loads(comment or "")
        except ValueError:
            d = None
        if not isinstance(d, dict):
            return {}
        return {k: str(d.get(k, "")) for k in ("username", "url", "notes", "updated")}

    def _items(self) -> dict:
        r = self._security(["dump-keychain"])
        if r.returncode != 0:
            raise VaultError("Could not list the keychain: " + _first_line(r.stderr.decode(errors="replace"), "security failed"))
        out = {}
        for block in re.split(r"(?m)^keychain: ", r.stdout.decode(errors="replace")):
            svc = self._attr(block, "svce")
            if svc and svc.startswith(self.PREFIX) and len(svc) > len(self.PREFIX):
                out[svc[len(self.PREFIX):]] = self._attr(block, "cmmt")
        return out

    def names(self) -> list[str]:
        return sorted(self._items())

    def list(self, probe: bool = False) -> dict:
        return {n: blank(**self._meta(c)) for n, c in sorted(self._items().items())}

    def exists(self, name: str) -> bool:
        return self._security(["find-generic-password", "-a", self.ACCOUNT, "-s", self._service(name)]).returncode == 0

    def read(self, name: str) -> dict:
        svc = self._service(name)
        r = self._security(["find-generic-password", "-a", self.ACCOUNT, "-s", svc, "-w"])
        if r.returncode != 0:
            raise VaultError(f"Could not read '{name}': " + _first_line(r.stderr.decode(errors="replace"), "not found"))
        text = r.stdout.decode(errors="replace")
        password = text[:-1] if text.endswith("\n") else text
        info = self._security(["find-generic-password", "-a", self.ACCOUNT, "-s", svc])
        meta = self._meta(self._attr(info.stdout.decode(errors="replace"), "cmmt")) if info.returncode == 0 else {}
        return blank(password=password, **meta)

    def write(self, name: str, entry: dict) -> None:
        self.check_name(name)
        if "\n" in entry["password"]:
            raise VaultError("The keychain backend cannot store a password that contains a line break.")
        comment = json.dumps({k: entry.get(k, "") for k in ("username", "url", "notes", "updated")}, ensure_ascii=True)
        r = self._security(["add-generic-password", "-U", "-a", self.ACCOUNT, "-s", self._service(name),
                            "-l", self._service(name), "-j", comment, "-w", entry["password"]])
        if r.returncode != 0:
            raise VaultError(f"Could not save '{name}': " + _first_line(r.stderr.decode(errors="replace"), "security failed"))

    def delete(self, name: str) -> None:
        r = self._security(["delete-generic-password", "-a", self.ACCOUNT, "-s", self._service(name)])
        if r.returncode != 0:
            raise VaultError(f"No entry named '{name}'.")


BACKENDS = {"pass": PassBackend, "keychain": KeychainBackend}
