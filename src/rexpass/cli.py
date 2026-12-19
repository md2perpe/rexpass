"""rexpass - a small encrypted password manager for the terminal (made for Rex).

Vault:  one file, AES-256-GCM, key derived from the master password with scrypt.
Rex:    `rexpass type NAME -b TARGET` types a password into another Rex pane via
        `rex send` (the secret goes over stdin, never on a command line).

Requires: Python 3.11+, the `cryptography` package.
"""
from __future__ import annotations

import argparse
import re
import base64
import getpass
import hashlib
import importlib.resources
import json
import os
import secrets
import shutil
import signal
import socket
import stat
import string
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import tomllib

from . import __version__
from .backends import BACKENDS, Backend
from .errors import Locked, VaultError, resolve_name

MAGIC = "rexpass"
VERSION = 1
# scrypt cost: ~128 MiB, well above the interactive minimum from the RFC 7914 notes.
KDF = {"name": "scrypt", "n": 2**15, "r": 8, "p": 1}
CLIP_SECONDS = 20


class AgentUnavailable(Exception):
    pass


# --------------------------------------------------------------------------- vault


def default_vault_path() -> Path:
    env = os.environ.get("REXPASS_VAULT")
    if env:
        return Path(env).expanduser()
    base = Path(os.environ.get("XDG_DATA_HOME", "~/.local/share")).expanduser()
    return base / "rexpass" / "vault.json"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _derive(password: str, salt: bytes, kdf: dict) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=kdf["n"],
        r=kdf["r"],
        p=kdf["p"],
        dklen=32,
        maxmem=256 * 1024 * 1024,
    )


def _header(kdf: dict, salt: bytes) -> dict:
    return {"magic": MAGIC, "version": VERSION, "kdf": kdf, "salt": _b64(salt)}


def _aad(header: dict) -> bytes:
    # The header is authenticated, so tampering with KDF parameters is detected.
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def seal(entries: dict, password: str, kdf: dict | None = None) -> dict:
    """Encrypt `entries` into a serialisable vault document (fresh salt + nonce)."""
    kdf = dict(kdf or KDF)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = _header(kdf, salt)
    key = _derive(password, salt, kdf)
    plaintext = json.dumps({"entries": entries}, separators=(",", ":")).encode()
    ct = AESGCM(key).encrypt(nonce, plaintext, _aad(header))
    return {**header, "nonce": _b64(nonce), "data": _b64(ct)}


def unseal(doc: dict, password: str) -> dict:
    try:
        if doc.get("magic") != MAGIC or doc.get("version") != VERSION:
            raise VaultError("Not a rexpass vault (or unsupported version).")
        header = {k: doc[k] for k in ("magic", "version", "kdf", "salt")}
        kdf = header["kdf"]
        if kdf.get("name") != "scrypt":
            raise VaultError("Unsupported KDF.")
        key = _derive(password, _unb64(header["salt"]), kdf)
        pt = AESGCM(key).decrypt(_unb64(doc["nonce"]), _unb64(doc["data"]), _aad(header))
    except InvalidTag:
        raise VaultError("Wrong master password, or the vault file is corrupted.") from None
    except (KeyError, ValueError, TypeError) as e:
        raise VaultError(f"Malformed vault file: {e}") from None
    return json.loads(pt)["entries"]


class Vault:
    def __init__(self, path: Path, password: str, entries: dict):
        self.path = path
        self.password = password
        self.entries = entries

    @classmethod
    def create(cls, path: Path, password: str) -> "Vault":
        if path.exists():
            raise VaultError(f"Vault already exists: {path}")
        v = cls(path, password, {})
        v.save()
        return v

    @classmethod
    def open(cls, path: Path, password: str) -> "Vault":
        try:
            doc = json.loads(path.read_text())
        except FileNotFoundError:
            raise VaultError(f"No vault at {path}. Run `rexpass init` first.") from None
        except json.JSONDecodeError:
            raise VaultError("Vault file is not valid JSON.") from None
        return cls(path, password, unseal(doc, password))

    def save(self) -> None:
        """Atomic write with 0600 permissions; re-seals with a fresh salt/nonce."""
        doc = seal(self.entries, self.password)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".vault-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(doc, f)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def put(self, name: str, *, username="", password="", url="", notes="") -> None:
        self.entries[name] = {
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        self.save()

    def resolve(self, name: str) -> tuple[str, dict]:
        """Exact name first, then a unique case-insensitive substring match."""
        found = resolve_name(self.entries, name)
        return found, self.entries[found]

    def get(self, name: str) -> dict:
        return self.resolve(name)[1]

    def remove(self, name: str) -> None:
        if name not in self.entries:
            raise VaultError(f"No entry named '{name}'.")
        del self.entries[name]
        self.save()


# --------------------------------------------------------------------------- helpers


def generate_password(length: int = 24, symbols: bool = True) -> str:
    if length < 8:
        raise VaultError("Password length must be at least 8.")
    lower, upper, digits = string.ascii_lowercase, string.ascii_uppercase, string.digits
    special = "!@#$%^&*()-_=+[]{};:,.?" if symbols else ""
    pools = [lower, upper, digits] + ([special] if special else [])
    alphabet = "".join(pools)
    chars = [secrets.choice(p) for p in pools]  # guarantee one of each class
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _clipboard_cmds():
    if sys.platform == "darwin":
        return ["pbcopy"], ["pbpaste"]
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"], ["wl-paste", "-n"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]
    if shutil.which("xsel"):
        return ["xsel", "-ib"], ["xsel", "-ob"]
    return None, None


def copy_to_clipboard(text: str, clear_after: int = CLIP_SECONDS) -> str:
    """Copy via a native tool when available, otherwise OSC 52. Returns the method."""
    copy, paste = _clipboard_cmds()
    if copy:
        subprocess.run(copy, input=text.encode(), check=True)
        if clear_after and os.fork() == 0:  # detached child clears the clipboard later
            try:
                os.setsid()
                time.sleep(clear_after)
                cur = subprocess.run(paste, capture_output=True).stdout.decode(errors="ignore")
                if cur == text:
                    subprocess.run(copy, input=b"")
            finally:
                os._exit(0)
        return "native"
    # OSC 52: the terminal sets the clipboard. Works over SSH too if the terminal allows it.
    if not sys.stderr.isatty():
        raise VaultError("No clipboard tool found and no terminal for OSC 52. Use --show.")
    seq = "\033]52;c;" + base64.b64encode(text.encode()).decode() + "\a"
    with open("/dev/tty", "w") as tty:
        tty.write(seq)
    if clear_after and os.fork() == 0:
        try:
            os.setsid()
            time.sleep(clear_after)
            with open("/dev/tty", "w") as tty:
                tty.write("\033]52;c;!\a")  # "!" asks the terminal to clear it
        except OSError:
            pass
        finally:
            os._exit(0)
    return "osc52"


def rex_send(target: str | None, text: str) -> None:
    """Type `text` into a Rex pane. Secret goes via stdin, not argv."""
    if not shutil.which("rex"):
        raise VaultError("`rex` CLI not found in PATH.")
    cmd = ["rex", "send"] + (["-b", target] if target else [])
    r = subprocess.run(cmd, input=text.encode(), capture_output=True)
    if r.returncode != 0:
        raise VaultError("rex send failed: " + r.stderr.decode(errors="ignore").strip())


def ask_master(confirm: bool = False) -> str:
    pw = getpass.getpass("Master password: ")
    if not pw:
        raise VaultError("Empty master password.")
    if confirm and getpass.getpass("Repeat master password: ") != pw:
        raise VaultError("Passwords do not match.")
    return pw


def open_vault(args) -> Vault:
    return Vault.open(args.vault, ask_master())


# --------------------------------------------------------------------------- agent
#
# `rexpass unlock` asks for the master password once (masked, in a real terminal),
# then keeps the decrypted vault in a background process and answers requests over a
# Unix socket. That lets non-interactive callers (Rex Lua actions) read entries
# without any password prompt. The socket is 0600 in a 0700 directory, every
# connection is checked against our uid, and the agent locks itself after being idle.

DEFAULT_IDLE_MINUTES = 15


def sock_path() -> Path:
    env = os.environ.get("REXPASS_SOCK")
    if env:
        return Path(env).expanduser()
    # Fixed location (not $TMPDIR / $XDG_RUNTIME_DIR) so the shell and the Rex
    # server process, which may have different environments, find the same socket.
    return Path("/tmp") / f"rexpass-{os.getuid()}" / "agent.sock"


def _prepare_sock_dir(path: Path) -> None:
    d = path.parent
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if "REXPASS_SOCK" in os.environ:
        return
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise VaultError(f"Unsafe socket directory {d} (must be a real directory, yours, mode 0700).")


def _peer_ok(conn: socket.socket) -> bool:
    opt = getattr(socket, "SO_PEERCRED", None)  # Linux; elsewhere the 0600 socket is the guard
    if opt is None:
        return True
    _pid, uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, opt, struct.calcsize("3i")))
    return uid == os.getuid()


def _public(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "password"}


def _vault_id(path: Path) -> str:
    return str(path.expanduser().resolve())


class AgentServer:
    def __init__(self, vault: Vault, path: Path, idle_seconds: int):
        self.vault = vault
        self.vault_id = _vault_id(vault.path)
        self.path = path
        self.idle = idle_seconds
        self.last = time.monotonic()
        self.stamp = self._stamp()
        self.srv = self._bind()

    def _stamp(self):
        st = self.vault.path.stat()
        return (st.st_mtime_ns, st.st_ino)  # save() replaces the file, so the inode changes too

    def _bind(self) -> socket.socket:
        _prepare_sock_dir(self.path)
        if self.path.exists() or self.path.is_symlink():
            if agent_alive():
                raise VaultError("An agent is already running (`rexpass lock` stops it).")
            self.path.unlink()  # stale socket from a dead agent
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            s.bind(str(self.path))
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)
        s.listen(8)
        s.settimeout(1.0)
        return s

    def _refresh(self) -> None:
        try:
            stamp = self._stamp()
        except FileNotFoundError:
            raise VaultError("The vault file has disappeared.") from None
        if stamp != self.stamp:
            self.vault.entries = Vault.open(self.vault.path, self.vault.password).entries
            self.stamp = stamp

    def handle(self, req: dict) -> tuple[dict, bool]:
        """Returns (response, stop_agent)."""
        op = req.get("op")
        if op == "ping":
            left = None if not self.idle else max(0, int(self.idle - (time.monotonic() - self.last)))
            return {"ok": True, "vault": self.vault_id, "idle_left": left}, False
        self.last = time.monotonic()
        if op == "lock":
            return {"ok": True}, True
        if req.get("vault") and req["vault"] != self.vault_id:
            return {"ok": False, "error": f"Agent is unlocked for a different vault ({self.vault_id})."}, False
        try:
            self._refresh()
            if op == "list":
                return {"ok": True, "entries": {n: _public(e) for n, e in self.vault.entries.items()}}, False
            if op == "get":
                name, entry = self.vault.resolve(str(req.get("name", "")))
                return {"ok": True, "name": name, "entry": entry}, False
            return {"ok": False, "error": f"Unknown op '{op}'."}, False
        except VaultError as e:
            # A failed reload usually means the master password changed: lock up.
            stop = "master password" in str(e) or "disappeared" in str(e)
            return {"ok": False, "error": str(e) + (" Agent locked." if stop else "")}, stop

    def _serve_conn(self, conn: socket.socket) -> bool:
        conn.settimeout(5)
        try:
            if not _peer_ok(conn):
                return False
            buf = b""
            while b"\n" not in buf and len(buf) < MAX_REQUEST:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            try:
                req = json.loads(buf.split(b"\n", 1)[0])
                if not isinstance(req, dict):
                    raise ValueError
            except ValueError:
                resp, stop = {"ok": False, "error": "Bad request."}, False
            else:
                resp, stop = self.handle(req)
            conn.sendall(json.dumps(resp).encode() + b"\n")
            return stop
        except OSError:
            return False

    def serve(self) -> None:
        try:
            while True:
                if self.idle and time.monotonic() - self.last > self.idle:
                    break
                try:
                    conn, _ = self.srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    if self._serve_conn(conn):
                        break
        finally:
            self.srv.close()
            try:
                self.path.unlink()
            except OSError:
                pass


MAX_REQUEST = 64 * 1024


def agent_request(op: str, **kw) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        try:
            s.connect(str(sock_path()))
        except OSError:  # missing socket, refused (stale), permission denied, ...
            raise AgentUnavailable from None
        s.sendall(json.dumps({"op": op, **kw}).encode() + b"\n")
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except OSError:  # timeout, reset or broken pipe: the agent went away (e.g. is shutting down)
        raise AgentUnavailable from None
    finally:
        s.close()
    if not buf.strip():  # closed the connection without answering
        raise AgentUnavailable
    try:
        return json.loads(buf)
    except ValueError:
        raise VaultError("Garbled reply from the agent.") from None


def agent_alive() -> bool:
    try:
        return bool(agent_request("ping").get("ok"))
    except (AgentUnavailable, VaultError):
        return False


def _harden_process() -> None:
    """Best effort: forbid ptrace/core dumps of the agent, which holds the key."""
    try:
        import ctypes
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if sys.platform.startswith("linux"):
            ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 0
    except Exception:
        pass


# --------------------------------------------------------------------------- backends
#
# The default backend is rexpass's own encrypted vault file (with the agent above). Others (`pass`,
# the macOS keychain) are in backends.py: they lock themselves, so no master password and no agent.

BACKEND_NAMES = ("file", *BACKENDS)


def config_path() -> Path:
    env = os.environ.get("REXPASS_CONFIG")
    if env:
        return Path(env).expanduser()
    base = Path(os.environ.get("XDG_CONFIG_HOME") or "~/.config").expanduser()
    return base / "rexpass" / "config.toml"


def _config_backend() -> str | None:
    try:
        with open(config_path(), "rb") as f:
            value = tomllib.load(f).get("backend")
    except FileNotFoundError:
        return None
    except (tomllib.TOMLDecodeError, OSError) as e:
        raise VaultError(f"Cannot read {config_path()}: {e}") from None
    return None if value is None else str(value)


def backend_name(flag: str | None = None) -> tuple[str, str]:
    """(name, where it was set): --backend, then $REXPASS_BACKEND, then the config file, then `file`."""
    for value, source in ((flag, "--backend"), (os.environ.get("REXPASS_BACKEND"), "$REXPASS_BACKEND")):
        if value:
            name = value
            break
    else:
        value = _config_backend()
        name, source = (value, str(config_path())) if value else ("file", "default")
    if name not in BACKEND_NAMES:
        raise VaultError(f"Unknown backend '{name}' (from {source}). Choose one of: {', '.join(BACKEND_NAMES)}.")
    return name, source


def make_store(name: str, interactive: bool) -> Backend | None:
    return None if name == "file" else BACKENDS[name](interactive=interactive)


def cmd_backend(args):
    if args.choice is None:
        name, source = backend_name(args.backend)
        print(f"{name}  (from {source})")
        return
    if args.choice not in BACKEND_NAMES:
        raise VaultError(f"Unknown backend '{args.choice}'. Choose one of: {', '.join(BACKEND_NAMES)}.")
    path = config_path()
    text = path.read_text() if path.exists() else ""
    line = f'backend = "{args.choice}"'
    if re.search(r"(?m)^\s*backend\s*=", text):
        text = re.sub(r"(?m)^\s*backend\s*=.*$", line, text)
    else:
        text = line + "\n" + text
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise VaultError(f"Not changing {path}: it would not be valid TOML ({e}).") from None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print(f"Backend is now '{args.choice}' ({path}).")
    if os.environ.get("REXPASS_BACKEND"):
        print("Note: $REXPASS_BACKEND is set and takes precedence.", file=sys.stderr)


def _not_available(args) -> VaultError:
    """Why --agent-only found no agent: there is no vault at all, or it is just locked."""
    if not args.vault.exists():
        return VaultError(f"No vault at {args.vault}. Run `rexpass init` first.")
    return Locked("Vault is locked. Run `rexpass unlock` in a terminal.")


def load_entry(args, name: str) -> tuple[str, dict]:
    """Entry via the agent if one is unlocked, otherwise by asking for the master password."""
    if args.store:
        found = args.store.resolve(name)
        return found, args.store.read(found)
    try:
        r = agent_request("get", name=name, vault=_vault_id(args.vault))
    except AgentUnavailable:
        if args.agent_only:
            raise _not_available(args) from None
        return open_vault(args).resolve(name)
    if not r.get("ok"):
        raise VaultError(r.get("error", "Agent error."))
    return r["name"], r["entry"]


def load_entries(args) -> dict:
    """All entries without passwords."""
    if args.store:
        return args.store.list(probe=args.agent_only)
    try:
        r = agent_request("list", vault=_vault_id(args.vault))
    except AgentUnavailable:
        if args.agent_only:
            raise _not_available(args) from None
        return {n: _public(e) for n, e in open_vault(args).entries.items()}
    if not r.get("ok"):
        raise VaultError(r.get("error", "Agent error."))
    return r["entries"]


# --------------------------------------------------------------------------- commands


def _external_only(args, what: str) -> None:
    raise VaultError(f"{what} does not apply to the '{args.backend_name}' backend.")


def cmd_init(args):
    if args.store:
        _external_only(args, "`init`")
    if args.vault.exists():
        raise VaultError(f"Vault already exists: {args.vault}")
    pw = ask_master(confirm=True)
    if len(pw) < 12:
        print("Warning: master password is short; use a long passphrase.", file=sys.stderr)
    Vault.create(args.vault, pw)
    print(f"Created {args.vault}")


def cmd_add(args):
    if not args.hold:
        return _add(args)
    try:
        _add(args)
    except (VaultError, EOFError) as e:
        # Running in a pane that closes when the command exits: keep the message readable.
        print(f"rexpass: {e if isinstance(e, VaultError) else NO_INPUT}", file=sys.stderr)
        _hold("Press Enter to close…")
        raise SystemExit(1) from None
    _hold("Press Enter to close…")


def _add(args):
    v = None
    if args.store:
        args.store.check_name(args.name)
        if args.store.exists(args.name) and not args.force:
            raise VaultError(f"'{args.name}' exists. Use --force to overwrite.")
    else:
        v = open_vault(args)
        if args.name in v.entries and not args.force:
            raise VaultError(f"'{args.name}' exists. Use --force to overwrite.")
    if args.generate:
        pw = generate_password(args.length, not args.no_symbols)
    else:
        pw = getpass.getpass("Entry password: ")
        if not pw:
            raise VaultError("Empty password.")
        if getpass.getpass("Repeat entry password: ") != pw:
            raise VaultError("Passwords do not match. Nothing was saved.")
    if args.store:
        args.store.write(args.name, {"username": args.user or "", "password": pw, "url": args.url or "",
                                     "notes": args.notes or "",
                                     "updated": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    else:
        v.put(args.name, username=args.user or "", password=pw, url=args.url or "", notes=args.notes or "")
    print(f"Saved '{args.name}'.")
    if args.generate:
        print(f"Generated a {args.length}-character password. Retrieve it with: rexpass get {args.name}")


def cmd_get(args):
    name, e = load_entry(args, args.name)
    if args.json:  # for scripts (the Rex Lua integration): name, username and password
        print(json.dumps({"name": name, "username": e["username"], "password": e["password"]}))
        return
    if args.field != "password":
        value = e.get(args.field, "")
        print(value)
        return
    if args.show:
        print(e["password"])
        return
    method = copy_to_clipboard(e["password"], args.clear)
    msg = f"Copied password for '{args.name}' ({method})"
    print(msg + (f"; clears in {args.clear}s." if args.clear else "."), file=sys.stderr)


def cmd_list(args):
    entries = load_entries(args)
    q = (args.query or "").lower()
    rows = [(n, e) for n, e in sorted(entries.items()) if q in n.lower() or q in e["url"].lower()]
    if args.json:
        print(json.dumps([{"name": n, "username": e["username"], "url": e["url"]} for n, e in rows]))
        return
    if not rows:
        print("(no entries)")
        return
    w = max(len(n) for n, _ in rows)
    for n, e in rows:
        print(f"{n:<{w}}  {e['username']}  {e['url']}".rstrip())


def cmd_show(args):
    _, e = load_entry(args, args.name)
    for k in ("username", "url", "notes", "updated"):
        print(f"{k:>9}: {e.get(k, '')}")
    print(f"{'password':>9}: ********  (use `get --show` or `get` to copy)")


def cmd_rm(args):
    v = None if args.store else open_vault(args)
    if args.store and not args.store.exists(args.name):
        raise VaultError(f"No entry named '{args.name}'.")
    if not args.yes:
        if input(f"Delete '{args.name}'? [y/N] ").strip().lower() != "y":
            print("Aborted.")
            return
    if args.store:
        args.store.delete(args.name)
    else:
        v.remove(args.name)
    print(f"Deleted '{args.name}'.")


def cmd_gen(args):
    print(generate_password(args.length, not args.no_symbols))


def cmd_type(args):
    """Type credentials into a Rex pane (default: the pane `rex send` targets by default)."""
    _, e = load_entry(args, args.name)
    if args.user:
        rex_send(args.block, e["username"] + ("\t" if args.tab else ""))
    rex_send(args.block, e["password"] + ("\n" if args.enter else ""))
    print(f"Typed into {args.block or 'default pane'}.", file=sys.stderr)


def cmd_passwd(args):
    if args.store:
        _external_only(args, "`passwd`")
    v = open_vault(args)
    new = ask_master(confirm=True)
    v.password = new
    v.save()
    try:
        agent_request("lock")  # the agent holds the old password
    except (AgentUnavailable, VaultError):
        pass
    print("Master password changed.")


def lua_file() -> Path:
    """The Rex Lua integration shipped inside this package."""
    return Path(str(importlib.resources.files("rexpass") / "data" / "rexpass.lua"))


def rex_config_dir() -> Path:
    """Where Rex reads init.lua: $REX_CONFIG's folder, else the platform default."""
    env = os.environ.get("REX_CONFIG")
    if env:
        return Path(env).expanduser().parent
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", "~")).expanduser() / "rex"
    base = os.environ.get("XDG_CONFIG_HOME")
    return (Path(base).expanduser() if base else Path.home() / ".config") / "rex"


def cmd_lua(args):
    src = lua_file()
    if not args.install:
        print(src)
        return
    dest_dir = args.to or rex_config_dir()
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "rexpass.lua"
    shutil.copyfile(src, dest)
    print(f"Installed {dest}")
    print("Now add to your Rex init.lua, then run `rex config check` and `rex config reload`:")
    print('    require("rexpass")')
    print('    rex.bind("cmd+shift+p", "rexpass_type")   -- pick your own keys')


NO_INPUT = "No input available (end of file). Is this running in a terminal that can be typed into?"


def _hold(prompt: str) -> None:
    try:
        input(prompt)
    except EOFError:
        pass


def _prompt_vault(args) -> Vault:
    """Ask for the master password; with --hold a wrong one may be retried (3 tries)."""
    if not args.vault.exists():
        raise VaultError(f"No vault at {args.vault}. Run `rexpass init` first.")
    tries = 3 if args.hold else 1
    for attempt in range(tries):
        try:
            return Vault.open(args.vault, ask_master())
        except VaultError as e:
            if "master password" not in str(e) or attempt == tries - 1:
                raise
            print(f"rexpass: {e} Try again.", file=sys.stderr)
    raise AssertionError("unreachable")


def _unlock_store(args):
    """Unlock an external store (gpg-agent for pass); with --hold a wrong passphrase may be retried."""
    tries = 3 if args.hold else 1
    for attempt in range(tries):
        try:
            print(args.store.unlock(lambda prompt: getpass.getpass(prompt)))
            return
        except VaultError as e:
            if "passphrase" not in str(e) or attempt == tries - 1:
                raise
            print(f"rexpass: {e} Try again.", file=sys.stderr)


def cmd_unlock(args):
    try:
        _unlock_store(args) if args.store else _unlock(args)
    except (VaultError, EOFError) as e:
        if not args.hold:
            raise
        # Running in a pane that closes when the command exits: keep the message readable.
        print(f"rexpass: {e if isinstance(e, VaultError) else NO_INPUT}", file=sys.stderr)
        _hold("Press Enter to close…")
        raise SystemExit(1) from None
    if args.hold:
        time.sleep(1.5)  # let "Unlocked." be read before the pane closes


def _unlock(args):
    if agent_alive():
        print("Already unlocked.")
        return
    vault = _prompt_vault(args)
    idle = args.timeout * 60
    server = AgentServer(vault, sock_path(), idle)
    when = f"after {args.timeout} min idle" if idle else "never (until `rexpass lock`)"
    if args.foreground:
        print(f"Unlocked. Serving on {server.path}; auto-lock {when}.", file=sys.stderr)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        server.serve()
        return
    sys.stdout.flush()
    if os.fork() != 0:  # parent: report and return to the shell
        server.srv.close()
        print(f"Unlocked. Auto-lock {when}.")
        return
    try:  # child: become the agent
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        _harden_process()
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        server.serve()
    except BaseException:
        pass
    finally:
        os._exit(0)


def cmd_lock(args):
    if args.store:
        print(args.store.lock())
        return
    try:
        agent_request("lock")
    except AgentUnavailable:
        print("Not unlocked.")
        return
    print("Locked.")


def cmd_status(args):
    if args.store:
        ok, text = args.store.status()
        print(text)
        print(f"backend: {args.backend_name}")
        if not ok:
            raise SystemExit(1)
        return
    try:
        r = agent_request("ping")
    except AgentUnavailable:
        print("locked")
        raise SystemExit(1)
    left = r.get("idle_left")
    print("unlocked" + (f" (auto-lock in {left // 60 + 1} min)" if left is not None else " (no auto-lock)"))
    print(f"vault: {r.get('vault')}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rexpass", description="Encrypted password manager for Rex.")
    p.add_argument("--vault", type=Path, default=default_vault_path(), help="vault file (env: REXPASS_VAULT)")
    p.add_argument("--version", action="version", version=f"rexpass {__version__}")
    p.add_argument("--backend", choices=BACKEND_NAMES,
                   help="where passwords are kept (env: REXPASS_BACKEND, or `backend = \"…\"` in "
                        "~/.config/rexpass/config.toml; default: file)")
    p.add_argument("--agent-only", action="store_true",
                   help="never prompt: use the unlocked agent or fail with exit code 3 (for scripts)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create a new vault").set_defaults(fn=cmd_init)

    a = sub.add_parser("add", help="add or overwrite an entry")
    a.add_argument("name")
    a.add_argument("-u", "--user")
    a.add_argument("--url")
    a.add_argument("--notes")
    a.add_argument("-g", "--generate", action="store_true", help="generate the password")
    a.add_argument("-l", "--length", type=int, default=24)
    a.add_argument("--no-symbols", action="store_true")
    a.add_argument("-f", "--force", action="store_true")
    a.add_argument("--hold", action="store_true",
                   help="for panes that close when the command exits: wait for Enter before closing")
    a.set_defaults(fn=cmd_add)

    g = sub.add_parser("get", help="copy a password (or print a field)")
    g.add_argument("name")
    g.add_argument("--field", choices=["password", "username", "url", "notes"], default="password")
    g.add_argument("--show", action="store_true", help="print the password instead of copying")
    g.add_argument("--json", action="store_true", help="print name, username and password as JSON (for scripts)")
    g.add_argument("--clear", type=int, default=CLIP_SECONDS, help="seconds before clipboard clears (0 = never)")
    g.set_defaults(fn=cmd_get)

    l = sub.add_parser("list", aliases=["ls"], help="list entries")
    l.add_argument("query", nargs="?")
    l.add_argument("--json", action="store_true", help="machine-readable output (never includes passwords)")
    l.set_defaults(fn=cmd_list)

    s = sub.add_parser("show", help="show an entry without the password")
    s.add_argument("name")
    s.set_defaults(fn=cmd_show)

    r = sub.add_parser("rm", help="delete an entry")
    r.add_argument("name")
    r.add_argument("-y", "--yes", action="store_true")
    r.set_defaults(fn=cmd_rm)

    n = sub.add_parser("gen", help="generate a random password")
    n.add_argument("-l", "--length", type=int, default=24)
    n.add_argument("--no-symbols", action="store_true")
    n.set_defaults(fn=cmd_gen)

    t = sub.add_parser("type", help="type credentials into a Rex pane via `rex send`")
    t.add_argument("name")
    t.add_argument("-b", "--block", help="target pane (id or label); default: rex's default target")
    t.add_argument("--user", action="store_true", help="type the username first")
    t.add_argument("--tab", action="store_true", help="press Tab after the username")
    t.add_argument("--enter", action="store_true", help="press Enter after the password")
    t.set_defaults(fn=cmd_type)

    u = sub.add_parser("unlock", help="unlock once and keep the vault available to other commands")
    u.add_argument("-t", "--timeout", type=int, default=DEFAULT_IDLE_MINUTES,
                   help=f"auto-lock after this many idle minutes (default {DEFAULT_IDLE_MINUTES}, 0 = never)")
    u.add_argument("--hold", action="store_true",
                   help="for panes that close when the command exits: allow 3 password tries, wait for Enter "
                        "after an error, and linger briefly after success")
    u.add_argument("--foreground", action="store_true", help="do not detach (for service managers/debugging)")
    u.set_defaults(fn=cmd_unlock)
    sub.add_parser("lock", help="stop the agent").set_defaults(fn=cmd_lock)
    sub.add_parser("status", help="is the agent unlocked?").set_defaults(fn=cmd_status)

    x = sub.add_parser("lua", help="locate or install the Rex command-palette integration (rexpass.lua)")
    x.add_argument("--install", action="store_true", help="copy it into the Rex config folder")
    x.add_argument("--to", type=Path, help="install into this folder instead of the Rex config folder")
    x.set_defaults(fn=cmd_lua)

    sub.add_parser("passwd", help="change the master password").set_defaults(fn=cmd_passwd)

    b = sub.add_parser("backend", help="show or choose where passwords are kept (file, pass, keychain)")
    b.add_argument("choice", nargs="?", help="set it in the config file")
    b.set_defaults(fn=cmd_backend)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.backend_name, _ = backend_name(args.backend)
        args.store = make_store(args.backend_name, interactive=not args.agent_only)
        args.fn(args)
    except Locked as e:
        print(f"rexpass: {e}", file=sys.stderr)
        return 3
    except VaultError as e:
        print(f"rexpass: {e}", file=sys.stderr)
        return 1
    except EOFError:
        print(f"rexpass: {NO_INPUT}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    return 0

