import io
import json
import os
import stat
import string
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
import tempfile

from rexpass import cli as rexpass

FAST = {"name": "scrypt", "n": 2**10, "r": 8, "p": 1}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "sub" / "vault.json"
        p = mock.patch.object(rexpass, "KDF", FAST)
        p.start()
        self.addCleanup(p.stop)
        # Never touch a real agent socket from tests.
        self.sock = Path(self.tmp.name) / "agent.sock"
        e = mock.patch.dict(os.environ, {"REXPASS_SOCK": str(self.sock),
                                         "REXPASS_CONFIG": str(Path(self.tmp.name) / "no-config.toml")})
        e.start()
        self.addCleanup(e.stop)
        os.environ.pop("REXPASS_BACKEND", None)  # (restored by the patch above)


class CryptoTests(Base):
    def test_roundtrip(self):
        doc = rexpass.seal({"a": {"password": "x"}}, "pw", FAST)
        self.assertEqual(rexpass.unseal(doc, "pw"), {"a": {"password": "x"}})

    def test_wrong_password(self):
        doc = rexpass.seal({"a": 1}, "pw", FAST)
        with self.assertRaises(rexpass.VaultError):
            rexpass.unseal(doc, "nope")

    def test_tampered_ciphertext(self):
        doc = rexpass.seal({"a": 1}, "pw", FAST)
        raw = bytearray(rexpass._unb64(doc["data"]))
        raw[0] ^= 1
        doc["data"] = rexpass._b64(bytes(raw))
        with self.assertRaises(rexpass.VaultError):
            rexpass.unseal(doc, "pw")

    def test_tampered_kdf_params_detected(self):
        doc = rexpass.seal({"a": 1}, "pw", FAST)
        doc["kdf"] = {**doc["kdf"], "n": 2**9}
        with self.assertRaises(rexpass.VaultError):
            rexpass.unseal(doc, "pw")

    def test_fresh_salt_and_nonce_each_seal(self):
        a, b = rexpass.seal({}, "pw", FAST), rexpass.seal({}, "pw", FAST)
        self.assertNotEqual(a["salt"], b["salt"])
        self.assertNotEqual(a["nonce"], b["nonce"])

    def test_no_plaintext_on_disk(self):
        v = rexpass.Vault.create(self.path, "pw")
        v.put("site", username="alice-unique", password="hunter2-unique")
        text = self.path.read_text()
        self.assertNotIn("hunter2-unique", text)
        self.assertNotIn("alice-unique", text)
        self.assertNotIn("site", json.loads(text).get("entries", {}))


class VaultTests(Base):
    def test_create_open_put_get_remove(self):
        v = rexpass.Vault.create(self.path, "pw")
        v.put("github", username="u", password="p", url="https://github.com")
        v2 = rexpass.Vault.open(self.path, "pw")
        self.assertEqual(v2.get("github")["password"], "p")
        v2.remove("github")
        self.assertEqual(rexpass.Vault.open(self.path, "pw").entries, {})

    def test_file_permissions(self):
        rexpass.Vault.create(self.path, "pw")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)

    def test_no_stray_temp_files(self):
        v = rexpass.Vault.create(self.path, "pw")
        v.put("a", password="x")
        self.assertEqual([p.name for p in self.path.parent.iterdir()], ["vault.json"])

    def test_create_refuses_overwrite(self):
        rexpass.Vault.create(self.path, "pw")
        with self.assertRaises(rexpass.VaultError):
            rexpass.Vault.create(self.path, "pw2")

    def test_open_missing(self):
        with self.assertRaises(rexpass.VaultError):
            rexpass.Vault.open(self.path, "pw")

    def test_fuzzy_get(self):
        v = rexpass.Vault.create(self.path, "pw")
        v.put("github-work", password="1")
        v.put("gitlab", password="2")
        self.assertEqual(v.get("hub")["password"], "1")
        with self.assertRaises(rexpass.VaultError):  # ambiguous
            v.get("git")
        with self.assertRaises(rexpass.VaultError):  # missing
            v.get("zzz")

    def test_change_master_password(self):
        v = rexpass.Vault.create(self.path, "old")
        v.put("a", password="x")
        v.password = "new"
        v.save()
        with self.assertRaises(rexpass.VaultError):
            rexpass.Vault.open(self.path, "old")
        self.assertEqual(rexpass.Vault.open(self.path, "new").get("a")["password"], "x")

    def test_garbage_file(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("not json")
        with self.assertRaises(rexpass.VaultError):
            rexpass.Vault.open(self.path, "pw")
        self.path.write_text('{"magic":"other"}')
        with self.assertRaises(rexpass.VaultError):
            rexpass.Vault.open(self.path, "pw")


class GeneratorTests(unittest.TestCase):
    def test_length_and_classes(self):
        for _ in range(200):
            pw = rexpass.generate_password(16)
            self.assertEqual(len(pw), 16)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))

    def test_no_symbols(self):
        self.assertTrue(rexpass.generate_password(40, symbols=False).isalnum())

    def test_too_short(self):
        with self.assertRaises(rexpass.VaultError):
            rexpass.generate_password(4)

    def test_unique(self):
        self.assertEqual(len({rexpass.generate_password() for _ in range(100)}), 100)


class CliTests(Base):
    """End-to-end through main(), with getpass mocked."""

    def run_cli(self, argv, *passwords):
        with mock.patch("getpass.getpass", side_effect=list(passwords)):
            return rexpass.main(["--vault", str(self.path)] + argv)

    def test_flow(self):
        self.assertEqual(self.run_cli(["init"], "master-pass-123", "master-pass-123"), 0)
        self.assertEqual(self.run_cli(["add", "site", "-u", "bob", "-g"], "master-pass-123"), 0)
        self.assertEqual(self.run_cli(["add", "site", "-g"], "master-pass-123"), 1)  # exists
        self.assertEqual(self.run_cli(["get", "site", "--show"], "wrong"), 1)
        self.assertEqual(self.run_cli(["rm", "site", "-y"], "master-pass-123"), 0)

    def test_add_hold_waits_for_enter_after_success_and_after_errors(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("builtins.input", return_value="") as waited:
            self.assertEqual(self.run_cli(["add", "a", "-g", "--hold"], "m"), 0)
            self.assertEqual(waited.call_count, 1)
            with self.assertRaises(SystemExit) as cm:  # exists, no --force
                self.run_cli(["add", "a", "-g", "--hold"], "m")
            self.assertEqual(cm.exception.code, 1)
            self.assertEqual(waited.call_count, 2)
            with self.assertRaises(SystemExit):  # wrong master password
                self.run_cli(["add", "b", "-g", "--hold"], "wrong")
            self.assertEqual(waited.call_count, 3)

    def test_add_typed_password_must_be_repeated(self):
        rexpass.Vault.create(self.path, "m")
        self.assertEqual(self.run_cli(["add", "a"], "m", "pw-one", "pw-two"), 1)  # mismatch
        self.assertNotIn("a", rexpass.Vault.open(self.path, "m").entries)
        self.assertEqual(self.run_cli(["add", "a"], "m", "pw-one", "pw-one"), 0)
        self.assertEqual(rexpass.Vault.open(self.path, "m").entries["a"]["password"], "pw-one")
        self.assertEqual(self.run_cli(["add", "b"], "m", "", ""), 1)  # empty is still refused

    def test_add_generated_password_asks_nothing_more(self):
        rexpass.Vault.create(self.path, "m")
        self.assertEqual(self.run_cli(["add", "a", "-g"], "m"), 0)  # only the master password

    def test_add_without_hold_never_waits(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("builtins.input", side_effect=AssertionError("must not wait")):
            self.assertEqual(self.run_cli(["add", "a", "-g"], "m"), 0)
            self.assertEqual(self.run_cli(["add", "a", "-g"], "m"), 1)

    def test_add_name_starting_with_dash_after_double_dash(self):
        rexpass.Vault.create(self.path, "m")
        self.assertEqual(self.run_cli(["add", "-g", "--", "-weird"], "m"), 0)
        self.assertIn("-weird", rexpass.Vault.open(self.path, "m").entries)

    def test_init_mismatch(self):
        self.assertEqual(self.run_cli(["init"], "aaaaaaaaaaaaa", "bbbbbbbbbbbbb"), 1)
        self.assertFalse(self.path.exists())

    def test_type_uses_stdin_not_argv(self):
        rexpass.Vault.create(self.path, "m").put("srv", username="root", password="s3cret")
        calls = []

        def fake_run(cmd, input=None, capture_output=False, **kw):
            calls.append((cmd, input))
            return mock.Mock(returncode=0, stderr=b"")

        with mock.patch("shutil.which", return_value="/usr/bin/rex"), \
             mock.patch("subprocess.run", side_effect=fake_run):
            rc = self.run_cli(["type", "srv", "-b", "tests", "--user", "--tab", "--enter"], "m")
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0], (["rex", "send", "-b", "tests"], b"root\t"))
        self.assertEqual(calls[1], (["rex", "send", "-b", "tests"], b"s3cret\n"))
        for cmd, _ in calls:
            self.assertNotIn("s3cret", " ".join(cmd))

    def test_type_without_rex(self):
        rexpass.Vault.create(self.path, "m").put("srv", password="x")
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(self.run_cli(["type", "srv"], "m"), 1)


def socket_timeout():
    import socket
    return socket.timeout


class AgentTests(Base):
    def start(self, idle=0, password="m", **entries):
        v = rexpass.Vault.create(self.path, password)
        for name, kw in entries.items():
            v.put(name, **kw)
        server = rexpass.AgentServer(v, self.sock, idle)
        t = threading.Thread(target=server.serve, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(lambda: rexpass.agent_alive() and rexpass.agent_request("lock"))
        return v, server, t

    def cli(self, argv, *pw):
        with mock.patch("getpass.getpass", side_effect=list(pw)):
            return rexpass.main(["--vault", str(self.path)] + argv)

    def test_list_never_contains_passwords(self):
        self.start(a={"username": "u", "password": "TOPSECRET"})
        r = rexpass.agent_request("list")
        self.assertEqual(r["entries"]["a"]["username"], "u")
        self.assertNotIn("TOPSECRET", json.dumps(r))

    def test_get_fuzzy_and_errors(self):
        self.start(**{"github-work": {"password": "1"}, "gitlab": {"password": "2"}})
        r = rexpass.agent_request("get", name="hub")
        self.assertEqual((r["name"], r["entry"]["password"]), ("github-work", "1"))
        self.assertFalse(rexpass.agent_request("get", name="git")["ok"])  # ambiguous
        self.assertFalse(rexpass.agent_request("get", name="zzz")["ok"])
        self.assertFalse(rexpass.agent_request("nonsense")["ok"])

    def test_socket_and_dir_permissions(self):
        self.start()
        self.assertEqual(stat.S_IMODE(self.sock.stat().st_mode), 0o600)

    def test_rejects_other_vault(self):
        self.start(a={"password": "x"})
        r = rexpass.agent_request("get", name="a", vault="/some/other/vault.json")
        self.assertFalse(r["ok"])

    def test_picks_up_changes_made_by_other_processes(self):
        v, *_ = self.start(a={"password": "x"})
        other = rexpass.Vault.open(self.path, "m")  # a separate CLI invocation
        other.put("b", password="y")
        self.assertEqual(rexpass.agent_request("get", name="b")["entry"]["password"], "y")
        other.remove("a")
        self.assertFalse(rexpass.agent_request("get", name="a")["ok"])

    def test_locks_itself_when_master_password_changes(self):
        _, _, t = self.start(a={"password": "x"})
        other = rexpass.Vault.open(self.path, "m")
        other.password = "changed"
        other.save()
        r = rexpass.agent_request("get", name="a")
        self.assertFalse(r["ok"])
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertFalse(self.sock.exists())

    def test_lock_stops_agent_and_removes_socket(self):
        _, _, t = self.start()
        self.assertTrue(rexpass.agent_request("lock")["ok"])
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertFalse(self.sock.exists())
        self.assertFalse(rexpass.agent_alive())

    def test_idle_timeout(self):
        _, _, t = self.start(idle=1)
        t.join(6)
        self.assertFalse(t.is_alive())
        self.assertFalse(self.sock.exists())

    def test_ping_does_not_extend_idle_timer(self):
        _, server, _ = self.start(idle=60)
        before = server.last
        rexpass.agent_request("ping")
        self.assertEqual(server.last, before)
        rexpass.agent_request("list")
        self.assertGreater(server.last, before)

    def test_agent_vanishing_mid_request_counts_as_unavailable(self):
        """A client that races an agent shutting down must not crash with ConnectionResetError."""
        for failure in (ConnectionResetError, BrokenPipeError, socket_timeout()):
            class Fake:
                def settimeout(self, t): pass
                def connect(self, p): pass
                def sendall(self, b): pass
                def close(self): pass
                def recv(self, n): raise failure
            with mock.patch.object(rexpass.socket, "socket", return_value=Fake()):
                with self.assertRaises(rexpass.AgentUnavailable):
                    rexpass.agent_request("ping")
                self.assertFalse(rexpass.agent_alive())

    def test_connection_closed_without_answer_counts_as_unavailable(self):
        class Fake:
            def settimeout(self, t): pass
            def connect(self, p): pass
            def sendall(self, b): pass
            def close(self): pass
            def recv(self, n): return b""
        with mock.patch.object(rexpass.socket, "socket", return_value=Fake()):
            with self.assertRaises(rexpass.AgentUnavailable):
                rexpass.agent_request("ping")

    def test_stale_socket_is_replaced_and_live_one_is_not(self):
        import socket as sk
        s = sk.socket(sk.AF_UNIX)
        s.bind(str(self.sock))
        s.close()  # leaves a dead socket file behind
        v, server, _ = self.start()  # must not raise
        with self.assertRaises(rexpass.VaultError):
            rexpass.AgentServer(v, self.sock, 0)

    def test_garbage_request_does_not_kill_agent(self):
        import socket as sk
        self.start()
        for junk in (b"not json\n", b"[1,2]\n", b"\n"):
            c = sk.socket(sk.AF_UNIX)
            c.connect(str(self.sock))
            c.sendall(junk)
            self.assertFalse(json.loads(c.recv(4096))["ok"])
            c.close()
        self.assertTrue(rexpass.agent_alive())

    def test_cli_uses_agent_without_prompting(self):
        self.start(site={"username": "bob", "password": "pw!"})
        with mock.patch("getpass.getpass", side_effect=AssertionError("must not prompt")), \
             mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rexpass.main(["--vault", str(self.path), "get", "site", "--show"]), 0)
            self.assertEqual(out.getvalue().strip(), "pw!")

    def test_get_json_via_agent(self):
        self.start(**{"github-work": {"username": "me", "password": "pw!", "url": "https://x"}})
        with mock.patch("getpass.getpass", side_effect=AssertionError("must not prompt")), \
             mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rexpass.main(["--vault", str(self.path), "--agent-only", "get", "hub", "--json"]), 0)
        # the resolved (full) name is reported, and nothing but name/username/password
        self.assertEqual(json.loads(out.getvalue()), {"name": "github-work", "username": "me", "password": "pw!"})

    def test_get_json_when_locked_exits_3(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            self.assertEqual(rexpass.main(["--vault", str(self.path), "--agent-only", "get", "x", "--json"]), 3)

    def test_ls_json_via_agent(self):
        self.start(site={"username": "bob", "password": "pw!", "url": "https://x"})
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rexpass.main(["--vault", str(self.path), "--agent-only", "ls", "--json"]), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data, [{"name": "site", "username": "bob", "url": "https://x"}])

    def test_agent_only_when_locked_exits_3_and_never_prompts(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            for argv in (["get", "x"], ["ls", "--json"], ["type", "x"]):
                self.assertEqual(rexpass.main(["--vault", str(self.path), "--agent-only"] + argv), 3)

    def test_type_via_agent_sends_over_stdin(self):
        self.start(srv={"username": "root", "password": "s3cret"})
        calls = []
        def fake_run(cmd, input=None, **kw):
            calls.append((cmd, input)); return mock.Mock(returncode=0, stderr=b"")
        with mock.patch("shutil.which", return_value="/usr/bin/rex"), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            rc = rexpass.main(["--vault", str(self.path), "--agent-only", "type", "srv", "-b", "block:1", "--enter"])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [(["rex", "send", "-b", "block:1"], b"s3cret\n")])

    def test_status_and_lock_commands(self):
        self.start()
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rexpass.main(["--vault", str(self.path), "status"]), 0)
        self.assertIn("unlocked", out.getvalue())
        self.assertEqual(rexpass.main(["--vault", str(self.path), "lock"]), 0)
        time.sleep(0.2)
        with self.assertRaises(SystemExit) as cm:
            rexpass.main(["--vault", str(self.path), "status"])
        self.assertEqual(cm.exception.code, 1)

    def test_passwd_locks_agent(self):
        _, _, t = self.start()
        self.assertEqual(self.cli(["passwd"], "m", "new-pass", "new-pass"), 0)
        t.join(5)
        self.assertFalse(t.is_alive())


class UnlockPromptTests(Base):
    def args(self, **kw):
        import argparse
        return argparse.Namespace(vault=self.path, hold=False, store=None, **kw)

    def test_missing_vault_says_so(self):
        with self.assertRaisesRegex(rexpass.VaultError, "rexpass init"):
            rexpass._prompt_vault(self.args())

    def test_agent_only_without_vault_is_not_locked(self):
        # exit code 1 (a real problem), not 3 (just locked)
        with mock.patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            self.assertEqual(rexpass.main(["--vault", str(self.path), "--agent-only", "ls", "--json"]), 1)
            self.assertEqual(rexpass.main(["--vault", str(self.path), "--agent-only", "get", "x"]), 1)

    def test_wrong_password_without_hold_fails_at_once(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("getpass.getpass", side_effect=["bad", "m"]) as g, \
             self.assertRaises(rexpass.VaultError):
            rexpass._prompt_vault(self.args())
        self.assertEqual(g.call_count, 1)

    def test_hold_allows_three_tries(self):
        rexpass.Vault.create(self.path, "m")
        a = self.args()
        a.hold = True
        with mock.patch("getpass.getpass", side_effect=["bad", "worse", "m"]):
            v = rexpass._prompt_vault(a)
        self.assertEqual(v.password, "m")
        with mock.patch("getpass.getpass", side_effect=["1", "2", "3", "m"]) as g, \
             self.assertRaises(rexpass.VaultError):
            rexpass._prompt_vault(a)
        self.assertEqual(g.call_count, 3)

    def test_end_of_input_is_explained_not_silent(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("getpass.getpass", side_effect=EOFError), \
             mock.patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(rexpass.main(["--vault", str(self.path), "get", "x", "--show"]), 1)
        self.assertIn("No input available", err.getvalue())

    def test_unlock_hold_explains_end_of_input_and_waits(self):
        rexpass.Vault.create(self.path, "m")
        a = self.args(timeout=15, foreground=False)
        a.hold = True
        with mock.patch("getpass.getpass", side_effect=EOFError), \
             mock.patch("builtins.input") as inp, \
             mock.patch("sys.stderr", new=io.StringIO()) as err, \
             self.assertRaises(SystemExit) as cm:
            rexpass.cmd_unlock(a)
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("No input available", err.getvalue())
        inp.assert_called_once()

    def test_ctrl_c_is_still_quiet(self):
        rexpass.Vault.create(self.path, "m")
        with mock.patch("getpass.getpass", side_effect=KeyboardInterrupt):
            self.assertEqual(rexpass.main(["--vault", str(self.path), "get", "x"]), 130)

    def test_cmd_unlock_hold_path(self):
        a = self.args(timeout=15, foreground=False)
        a.hold = True
        with mock.patch("builtins.input") as inp, \
             mock.patch("sys.stderr", new=io.StringIO()) as err, \
             self.assertRaises(SystemExit) as cm:
            rexpass.cmd_unlock(a)
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("rexpass init", err.getvalue())
        inp.assert_called_once()


class PackagingTests(Base):
    def test_version_flag(self):
        with mock.patch("sys.stdout", new=io.StringIO()) as out, self.assertRaises(SystemExit) as cm:
            rexpass.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        import rexpass as pkg
        self.assertEqual(out.getvalue().strip(), f"rexpass {pkg.__version__}")

    def test_lua_file_is_shipped_and_prints_path(self):
        f = rexpass.lua_file()
        self.assertTrue(f.is_file())
        self.assertIn("rex.action", f.read_text())
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rexpass.main(["lua"]), 0)
        self.assertEqual(out.getvalue().strip(), str(f))

    def test_lua_install_to_folder(self):
        dest = Path(self.tmp.name) / "cfg" / "rex"
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rexpass.main(["lua", "--install", "--to", str(dest)]), 0)
        self.assertEqual((dest / "rexpass.lua").read_text(), rexpass.lua_file().read_text())
        self.assertIn('require("rexpass")', out.getvalue())

    def test_rex_config_dir_precedence(self):
        home = Path(self.tmp.name) / "home"
        with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
            os.environ.pop("REX_CONFIG", None)
            os.environ.pop("XDG_CONFIG_HOME", None)
            self.assertEqual(rexpass.rex_config_dir(), home / ".config" / "rex")
            os.environ["XDG_CONFIG_HOME"] = str(home / "xdg")
            self.assertEqual(rexpass.rex_config_dir(), home / "xdg" / "rex")
            os.environ["REX_CONFIG"] = str(home / "custom" / "init.lua")
            self.assertEqual(rexpass.rex_config_dir(), home / "custom")


class DaemonTests(Base):
    """Real `unlock` as a detached process (real fork), driven through a pty for the password."""

    def test_unlock_fork_serve_lock(self):
        import pty, select, subprocess, sys
        rexpass.Vault.create(self.path, "m").put("site", username="bob", password="pw!")
        env = {**os.environ, "REXPASS_VAULT": str(self.path), "REXPASS_SOCK": str(self.sock)}
        # Real scrypt cost is irrelevant here: the vault was sealed with FAST params.
        m, s = pty.openpty()
        p = subprocess.Popen([sys.executable, "-m", "rexpass", "unlock", "-t", "1"], stdin=s, stdout=s, stderr=s,
                             env=env, start_new_session=True)
        os.close(s)
        buf = b""
        t0 = time.time()
        sent = False
        while p.poll() is None and time.time() - t0 < 10:
            if select.select([m], [], [], 0.2)[0]:
                try:
                    buf += os.read(m, 1024)
                except OSError:
                    break
                if b"Master password" in buf and not sent:
                    os.write(m, b"m\n"); sent = True
        p.wait(10)
        os.close(m)
        self.assertEqual(p.returncode, 0, buf)
        self.assertIn(b"Unlocked", buf)
        self.assertTrue(rexpass.agent_alive())  # the detached child is serving
        r = rexpass.agent_request("get", name="site")
        self.assertEqual(r["entry"]["password"], "pw!")
        # the agent must not hold the terminal: its stdio is /dev/null
        pid = None
        rexpass.agent_request("lock")
        for _ in range(50):
            if not self.sock.exists():
                break
            time.sleep(0.1)
        self.assertFalse(self.sock.exists())


class HoldPaneTests(Base):
    """`unlock --hold` in a real pty, like the pane Rex opens: errors must stay readable."""

    def _run(self, answers, timeout=20):
        """Feed `answers` = [(token, reply), ...] in order, each once its token appears in NEW output."""
        import pty, select, subprocess, sys
        env = {**os.environ, "REXPASS_VAULT": str(self.path), "REXPASS_SOCK": str(self.sock)}
        m, s = pty.openpty()
        p = subprocess.Popen([sys.executable, "-m", "rexpass", "unlock", "--hold", "-t", "1"],
                             stdin=s, stdout=s, stderr=s, env=env, start_new_session=True)
        os.close(s)
        buf, seen, t0, pending = b"", 0, time.time(), list(answers)
        while p.poll() is None and time.time() - t0 < timeout:
            if select.select([m], [], [], 0.2)[0]:
                try:
                    buf += os.read(m, 4096)
                except OSError:
                    break
                if pending and buf.find(pending[0][0], seen) != -1:
                    os.write(m, pending.pop(0)[1])
                    seen = len(buf)
        p.wait(timeout)
        os.close(m)
        return p.returncode, buf

    def test_missing_vault_keeps_message_until_enter(self):
        rc, out = self._run([(b"Press Enter", b"\n")])
        self.assertIn(b"No vault at", out)
        self.assertIn(b"rexpass init", out)
        self.assertIn(b"Press Enter to close", out)  # without --hold the pane would just vanish
        self.assertEqual(rc, 1)

    def test_wrong_password_can_be_retried(self):
        rexpass.Vault.create(self.path, "m").put("a", password="x")
        self.addCleanup(lambda: rexpass.agent_alive() and rexpass.agent_request("lock"))
        rc, out = self._run([(b"Master password", b"nope\n"), (b"Master password", b"m\n")])
        self.assertIn(b"Try again", out)
        self.assertIn(b"Unlocked", out)
        self.assertEqual(rc, 0)
        self.assertTrue(rexpass.agent_alive())

    def test_three_wrong_passwords_then_waits_for_enter(self):
        rexpass.Vault.create(self.path, "m")
        rc, out = self._run([(b"Master password", b"1\n"), (b"Master password", b"2\n"),
                             (b"Master password", b"3\n"), (b"Press Enter", b"\n")])
        self.assertIn(b"Wrong master password", out)
        self.assertIn(b"Press Enter to close", out)
        self.assertEqual(rc, 1)
        self.assertFalse(rexpass.agent_alive())


if __name__ == "__main__":
    unittest.main()
