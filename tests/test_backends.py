"""The `pass` and macOS keychain backends, and choosing between backends.

`pass` is tested against the real `pass` and `gpg` (skipped if they are not installed), with a throwaway
GNUPGHOME and a passphrase-protected key, so locking and unlocking are real too.
The keychain backend is tested against a stand-in `security` command that imitates the output format
(it was written from the documentation, not from a Mac: see the README).
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rexpass import backends
from rexpass import cli as rexpass

GPG_PASSPHRASE = "gpg-pass-phrase"
HAVE_PASS = bool(shutil.which("pass") and shutil.which("gpg") and shutil.which("gpgconf"))

KEY_PARAMS = f"""%echo generating
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: Test
Name-Email: test@example.com
Expire-Date: 0
Passphrase: {GPG_PASSPHRASE}
%commit
"""


class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)
        env = {"REXPASS_SOCK": str(self.t / "agent.sock"), "REXPASS_CONFIG": str(self.t / "config.toml")}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("REXPASS_BACKEND", None)

    def run_cli(self, argv, *passwords):
        """-> (exit code, stdout, stderr). getpass answers come from `passwords`."""
        with mock.patch("getpass.getpass", side_effect=list(passwords)), \
             mock.patch("sys.stdout", new=io.StringIO()) as out, \
             mock.patch("sys.stderr", new=io.StringIO()) as err:
            try:
                rc = rexpass.main(argv)
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()


# --------------------------------------------------------------------------- choosing a backend


class ChoiceTests(CliCase):
    def test_default_is_the_vault_file(self):
        self.assertEqual(rexpass.backend_name(), ("file", "default"))

    def test_order_flag_then_env_then_config(self):
        (self.t / "config.toml").write_text('backend = "keychain"\n')
        self.assertEqual(rexpass.backend_name()[0], "keychain")
        with mock.patch.dict(os.environ, {"REXPASS_BACKEND": "pass"}):
            self.assertEqual(rexpass.backend_name()[0], "pass")
            self.assertEqual(rexpass.backend_name("file")[0], "file")

    def test_unknown_backend_is_an_error_naming_the_source(self):
        with mock.patch.dict(os.environ, {"REXPASS_BACKEND": "lastpass"}):
            rc, _, err = self.run_cli(["ls"])
        self.assertEqual(rc, 1)
        self.assertIn("Unknown backend 'lastpass'", err)
        self.assertIn("REXPASS_BACKEND", err)

    def test_broken_config_is_reported(self):
        (self.t / "config.toml").write_text("backend = = =\n")
        rc, _, err = self.run_cli(["ls"])
        self.assertEqual(rc, 1)
        self.assertIn("config.toml", err)

    def test_backend_command_shows_and_sets(self):
        rc, out, _ = self.run_cli(["backend"])
        self.assertEqual((rc, out.strip()), (0, "file  (from default)"))
        rc, out, _ = self.run_cli(["backend", "pass"])
        self.assertEqual(rc, 0)
        self.assertEqual((self.t / "config.toml").read_text(), 'backend = "pass"\n')
        self.assertIn("pass", self.run_cli(["backend"])[1])
        self.run_cli(["backend", "keychain"])
        self.assertEqual((self.t / "config.toml").read_text(), 'backend = "keychain"\n')  # replaced, not appended

    def test_backend_command_keeps_other_settings_and_rejects_nonsense(self):
        (self.t / "config.toml").write_text('# mine\nother = 1\n')
        self.run_cli(["backend", "pass"])
        self.assertEqual((self.t / "config.toml").read_text(), 'backend = "pass"\n# mine\nother = 1\n')
        rc, _, err = self.run_cli(["backend", "nope"])
        self.assertEqual(rc, 1)
        self.assertIn("Unknown backend", err)

    def test_env_overrides_the_command_with_a_note(self):
        with mock.patch.dict(os.environ, {"REXPASS_BACKEND": "file"}):
            rc, _, err = self.run_cli(["backend", "pass"])
        self.assertIn("takes precedence", err)

    def test_file_backend_commands_are_unchanged_by_the_new_code(self):
        path = self.t / "v.json"
        rc, _, _ = self.run_cli(["--vault", str(path), "init"], "a-long-master-password", "a-long-master-password")
        self.assertEqual(rc, 0)
        self.assertTrue(path.exists())


# --------------------------------------------------------------------------- pass: format


class PassFormatTests(unittest.TestCase):
    def test_parse_conventional_entry(self):
        e = backends.PassBackend.parse("s3cret\nusername: me\nURL: https://x.example\nsecond note\nmore\n")
        self.assertEqual((e["password"], e["username"], e["url"]), ("s3cret", "me", "https://x.example"))
        self.assertEqual(e["notes"], "second note\nmore")

    def test_parse_accepts_other_common_names_and_keeps_unknown_lines(self):
        e = backends.PassBackend.parse("pw\nlogin: bob\nwebsite: https://y\nemail: b@y\n")
        self.assertEqual((e["username"], e["url"], e["notes"]), ("bob", "https://y", "email: b@y"))

    def test_parse_password_only_and_empty(self):
        self.assertEqual(backends.PassBackend.parse("pw\n")["password"], "pw")
        self.assertEqual(backends.PassBackend.parse("pw")["notes"], "")
        self.assertEqual(backends.PassBackend.parse("")["password"], "")

    def test_dump_roundtrips(self):
        e = backends.blank(password="pw", username="me", url="https://x", notes="a\nb")
        self.assertEqual(backends.PassBackend.dump(e), "pw\nusername: me\nurl: https://x\na\nb\n")
        back = backends.PassBackend.parse(backends.PassBackend.dump(e))
        self.assertEqual({k: back[k] for k in ("password", "username", "url", "notes")},
                         {k: e[k] for k in ("password", "username", "url", "notes")})

    def test_dump_refuses_line_breaks_it_cannot_represent(self):
        for field in ("password", "username", "url"):
            with self.assertRaises(rexpass.VaultError):
                backends.PassBackend.dump(backends.blank(**{"password": "pw", field: "a\nb"}))

    def test_names_that_pass_would_misread_are_refused(self):
        b = backends.PassBackend()
        for bad in ("", " x", "../x", "/abs", "a//b", "a/", ".git/x", "x\ny"):
            with self.assertRaises(rexpass.VaultError, msg=repr(bad)):
                b.check_name(bad)
        for good in ("x", "web/site", "-dash", "with space/ok"):
            b.check_name(good)


# --------------------------------------------------------------------------- pass: the real thing


@unittest.skipUnless(HAVE_PASS, "pass/gpg not installed")
class PassTests(CliCase):
    @classmethod
    def setUpClass(cls):
        cls.gnupg = tempfile.TemporaryDirectory()
        os.chmod(cls.gnupg.name, 0o700)
        env = {**os.environ, "GNUPGHOME": cls.gnupg.name}
        r = subprocess.run(["gpg", "--batch", "--gen-key"], input=KEY_PARAMS.encode(), env=env, capture_output=True)
        if r.returncode != 0:  # pragma: no cover
            raise unittest.SkipTest("cannot create a test key: " + r.stderr.decode()[:200])

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env={**os.environ, "GNUPGHOME": cls.gnupg.name},
                       capture_output=True)
        cls.gnupg.cleanup()

    def setUp(self):
        super().setUp()
        self.store = self.t / "store"
        p = mock.patch.dict(os.environ, {"GNUPGHOME": self.gnupg.name, "PASSWORD_STORE_DIR": str(self.store),
                                         "REXPASS_BACKEND": "pass"})
        p.start()
        self.addCleanup(p.stop)
        r = subprocess.run(["pass", "init", "test@example.com"], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.addCleanup(lambda: subprocess.run(["gpgconf", "--reload", "gpg-agent"], capture_output=True))
        self.prime()

    def prime(self):
        """Have gpg-agent hold the passphrase, without needing an entry in the store."""
        probe = self.t / "probe.gpg"
        subprocess.run(["gpg", "--batch", "--yes", "-e", "-r", "test@example.com", "-o", str(probe)],
                       input=b"x", capture_output=True, check=True)
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "-d", str(probe)],
                       input=(GPG_PASSPHRASE + "\n").encode(), capture_output=True, check=True)

    def unlock(self):
        rc, _, err = self.run_cli(["unlock"], GPG_PASSPHRASE)
        self.assertEqual(rc, 0, err)

    def lock(self):
        rc, out, _ = self.run_cli(["lock"])
        self.assertEqual((rc, out.split()[0]), (0, "Locked."))

    def test_add_get_list_show_rm(self):
        rc, out, err = self.run_cli(["add", "web/github", "-u", "me", "--url", "https://github.com",
                                     "--notes", "work", "-g"])  # no password prompt at all for -g
        self.assertEqual((rc, out.splitlines()[0]), (0, "Saved 'web/github'."), err)
        self.assertTrue((self.store / "web" / "github.gpg").exists())

        rc, out, err = self.run_cli(["get", "github", "--show"])  # unique substring, like the file backend
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(out.strip()), 24)

        rc, out, _ = self.run_cli(["get", "web/github", "--json"])
        got = json.loads(out)
        self.assertEqual((got["name"], got["username"]), ("web/github", "me"))
        self.assertEqual(len(got["password"]), 24)

        rc, out, _ = self.run_cli(["ls", "--json"])
        self.assertEqual(json.loads(out), [{"name": "web/github", "username": "", "url": ""}])  # names only, no decrypting

        rc, out, _ = self.run_cli(["show", "github"])
        self.assertIn("username: me", out)
        self.assertIn("url: https://github.com", out)
        self.assertNotIn(got["password"], out)

        rc, out, _ = self.run_cli(["rm", "-y", "web/github"])
        self.assertEqual((rc, out.strip()), (0, "Deleted 'web/github'."))
        self.assertFalse((self.store / "web" / "github.gpg").exists())

    def test_the_file_on_disk_is_a_normal_pass_entry(self):
        self.run_cli(["add", "srv", "-u", "root", "--url", "ssh://srv", "--notes", "rack 3"], "typed-pw", "typed-pw")
        shown = subprocess.run(["pass", "show", "srv"], capture_output=True, text=True).stdout
        self.assertEqual(shown, "typed-pw\nusername: root\nurl: ssh://srv\nrack 3\n")

    def test_typed_password_is_confirmed(self):
        rc, _, err = self.run_cli(["add", "srv"], "one", "two")
        self.assertEqual(rc, 1)
        self.assertIn("do not match", err)
        self.assertFalse((self.store / "srv.gpg").exists())

    def test_existing_entry_needs_force(self):
        self.run_cli(["add", "srv", "-g"])
        rc, _, err = self.run_cli(["add", "srv", "-g"])
        self.assertEqual(rc, 1)
        self.assertIn("exists", err)
        first = subprocess.run(["pass", "show", "srv"], capture_output=True, text=True).stdout
        rc, _, _ = self.run_cli(["add", "srv", "-g", "--force"])
        self.assertEqual(rc, 0)
        self.assertNotEqual(first, subprocess.run(["pass", "show", "srv"], capture_output=True, text=True).stdout)

    def test_entries_made_with_pass_itself_are_read(self):
        subprocess.run(["pass", "insert", "-m", "-f", "mail/work"], input="pw!\nlogin: bob\nwebsite: https://m\n",
                       text=True, capture_output=True)
        rc, out, _ = self.run_cli(["get", "mail/work", "--json"])
        self.assertEqual(json.loads(out), {"name": "mail/work", "username": "bob", "password": "pw!"})

    def test_dash_names_and_ambiguity_and_missing(self):
        self.run_cli(["add", "-g", "--", "-dash"])
        self.run_cli(["add", "-g", "a/one"])
        self.run_cli(["add", "-g", "a/two"])
        rc, out, _ = self.run_cli(["get", "--show", "--", "-dash"])
        self.assertEqual(rc, 0)
        rc, _, err = self.run_cli(["get", "a/", "--show"])
        self.assertEqual(rc, 1)
        self.assertIn("Ambiguous", err)
        self.assertEqual(self.run_cli(["get", "zzz", "--show"])[0], 1)
        self.assertEqual(self.run_cli(["rm", "-y", "zzz"])[0], 1)

    def test_hidden_folders_are_not_entries(self):
        self.run_cli(["add", "-g", "x"])
        (self.store / ".git").mkdir()
        (self.store / ".git" / "fake.gpg").write_text("")
        self.assertEqual([r["name"] for r in json.loads(self.run_cli(["ls", "--json"])[1])], ["x"])

    def test_init_and_passwd_do_not_apply(self):
        for cmd in (["init"], ["passwd"]):
            rc, _, err = self.run_cli(cmd)
            self.assertEqual(rc, 1)
            self.assertIn("does not apply to the 'pass' backend", err)

    # -- locking: gpg-agent

    def test_locked_store_gives_exit_3_and_never_prompts(self):
        self.run_cli(["add", "-g", "srv"])
        self.lock()
        for cmd in (["ls", "--json"], ["get", "srv", "--json"]):
            rc, out, err = self.run_cli(["--agent-only"] + cmd)  # getpass would raise: it must not be asked
            self.assertEqual(rc, 3, (cmd, err))
            self.assertEqual(out, "")
            self.assertIn("locked", err)

    def test_unlock_then_agent_only_works(self):
        self.run_cli(["add", "-g", "srv", "-u", "root"])
        self.lock()
        self.assertEqual(self.run_cli(["--agent-only", "ls", "--json"])[0], 3)
        self.unlock()
        rc, out, _ = self.run_cli(["--agent-only", "get", "srv", "--json"])
        self.assertEqual((rc, json.loads(out)["username"]), (0, "root"))
        self.assertEqual(self.run_cli(["--agent-only", "ls", "--json"])[0], 0)

    def test_wrong_passphrase(self):
        self.run_cli(["add", "-g", "srv"])
        self.lock()
        rc, _, err = self.run_cli(["unlock"], "not the passphrase")
        self.assertEqual(rc, 1)
        self.assertIn("Wrong GPG passphrase", err)
        self.assertEqual(self.run_cli(["--agent-only", "ls", "--json"])[0], 3)

    def test_hold_allows_three_tries(self):
        self.run_cli(["add", "-g", "srv"])
        self.lock()
        rc, out, err = self.run_cli(["unlock", "--hold"], "bad", "worse", GPG_PASSPHRASE)
        self.assertEqual(rc, 0, err)
        self.assertEqual(err.count("Try again"), 2)
        self.assertIn("Unlocked", out)

    def test_status_and_lock_output(self):
        self.run_cli(["add", "-g", "srv"])
        rc, out, _ = self.run_cli(["status"])
        self.assertEqual(rc, 0)
        self.assertIn("unlocked", out)
        self.lock()
        rc, out, _ = self.run_cli(["status"])
        self.assertEqual((rc, out.splitlines()[0]), (1, "locked"))

    def test_empty_store_has_nothing_to_unlock(self):
        rc, out, _ = self.run_cli(["unlock"])
        self.assertEqual(rc, 0)
        self.assertIn("no entries", out)

    def test_type_uses_the_entry_from_pass(self):
        self.run_cli(["add", "srv", "-u", "root"], "pw-from-pass", "pw-from-pass")
        sent = []
        with mock.patch.object(rexpass, "rex_send", side_effect=lambda t, text: sent.append((t, text))):
            rc, _, _ = self.run_cli(["type", "srv", "-b", "tests", "--user", "--tab", "--enter"])
        self.assertEqual((rc, sent), (0, [("tests", "root\t"), ("tests", "pw-from-pass\n")]))

    def test_missing_pass_command_is_explained(self):
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            rc, _, err = self.run_cli(["add", "x", "-g"])
        self.assertEqual(rc, 1)
        self.assertIn("`pass` was not found", err)


# --------------------------------------------------------------------------- keychain, with a stand-in `security`

FAKE_SECURITY = r'''#!/usr/bin/env python3
import json, os, sys
db = os.environ["FAKE_SECURITY_DB"]
items = json.load(open(db)) if os.path.exists(db) else []
with open(os.environ["FAKE_SECURITY_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
cmd, args = sys.argv[1], sys.argv[2:]

def fmt(v):
    if v is None:
        return "<NULL>"
    raw = v.encode()
    if all(32 <= b < 127 for b in raw):
        return '"%s"' % v
    return "0x%s  \"%s\"" % (raw.hex().upper(), "".join(chr(b) if 32 <= b < 127 else "\\%03o" % b for b in raw))

def block(it):
    return ('keychain: "/fake/login.keychain-db"\nversion: 512\nclass: "genp"\nattributes:\n'
            '    0x00000007 <blob>=%s\n    "acct"<blob>=%s\n    "cmmt"<blob>=%s\n    "svce"<blob>=%s\n'
            % (fmt(it["svce"]), fmt(it["acct"]), fmt(it.get("cmmt")), fmt(it["svce"])))

def find(a, s):
    for it in items:
        if it["svce"] == s and it["acct"] == a:
            return it

opts, flags, i = {}, set(), 0
while i < len(args):
    o = args[i]
    if o in ("-U",) or (o == "-w" and cmd != "add-generic-password"):
        flags.add(o); i += 1
    elif o in ("-a", "-s", "-l", "-j", "-w"):
        opts[o] = args[i + 1]; i += 2
    else:
        i += 1  # keychain path

if cmd == "add-generic-password":
    it = find(opts["-a"], opts["-s"])
    if it and "-U" not in flags:
        sys.stderr.write("security: SecKeychainItemCreateFromContent: The specified item already exists in the keychain.\n"); sys.exit(45)
    if not it:
        it = {"svce": opts["-s"], "acct": opts["-a"]}; items.append(it)
    it["cmmt"] = opts.get("-j"); it["secret"] = opts["-w"]
elif cmd == "find-generic-password":
    it = find(opts["-a"], opts["-s"])
    if not it:
        sys.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n"); sys.exit(44)
    print(it["secret"] if "-w" in flags else block(it), end="" if "-w" not in flags else "\n")
elif cmd == "delete-generic-password":
    it = find(opts["-a"], opts["-s"])
    if not it:
        sys.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n"); sys.exit(44)
    items.remove(it)
elif cmd == "dump-keychain":
    for it in items:
        print(block(it), end="")
else:
    sys.stderr.write("unknown command\n"); sys.exit(2)
json.dump(items, open(db, "w"))
'''


class KeychainTests(CliCase):
    def setUp(self):
        super().setUp()
        bindir = self.t / "bin"
        bindir.mkdir()
        sec = bindir / "security"
        sec.write_text(FAKE_SECURITY)
        sec.chmod(0o755)
        self.log = self.t / "security.log"
        p = mock.patch.dict(os.environ, {
            "PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_SECURITY_DB": str(self.t / "db.json"),
            "FAKE_SECURITY_LOG": str(self.log), "REXPASS_BACKEND": "keychain"})
        p.start()
        self.addCleanup(p.stop)

    def db(self):
        return json.loads((self.t / "db.json").read_text())

    def calls(self):
        return [json.loads(l) for l in self.log.read_text().splitlines()]

    def test_add_get_list_show_rm(self):
        rc, out, err = self.run_cli(["add", "github", "-u", "me", "--url", "https://github.com", "--notes", "work"],
                                    "pw-1", "pw-1")
        self.assertEqual((rc, out.strip()), (0, "Saved 'github'."), err)
        item = self.db()[0]
        self.assertEqual((item["svce"], item["acct"], item["secret"]), ("rexpass:github", "rexpass", "pw-1"))
        self.assertEqual(json.loads(item["cmmt"])["username"], "me")

        rc, out, _ = self.run_cli(["get", "hub", "--json"])  # substring resolve
        self.assertEqual(json.loads(out), {"name": "github", "username": "me", "password": "pw-1"})
        rc, out, _ = self.run_cli(["ls", "--json"])
        self.assertEqual(json.loads(out), [{"name": "github", "username": "me", "url": "https://github.com"}])
        rc, out, _ = self.run_cli(["show", "github"])
        self.assertIn("notes: work", out)
        self.assertNotIn("pw-1", out)
        self.assertEqual(self.run_cli(["rm", "-y", "github"])[0], 0)
        self.assertEqual(self.db(), [])
        self.assertEqual(self.run_cli(["get", "github", "--show"])[0], 1)

    def test_only_rexpass_items_are_listed(self):
        self.run_cli(["add", "-g", "mine"])
        data = self.db()
        data.append({"svce": "Wi-Fi", "acct": "home", "cmmt": None, "secret": "x"})
        data.append({"svce": "rexpass:", "acct": "rexpass", "cmmt": None, "secret": "x"})  # no name: ignored
        (self.t / "db.json").write_text(json.dumps(data))
        self.assertEqual([r["name"] for r in json.loads(self.run_cli(["ls", "--json"])[1])], ["mine"])
        self.assertEqual(self.run_cli(["get", "Wi-Fi", "--show"])[0], 1)  # not reachable through rexpass

    def test_overwrite_updates_the_same_item(self):
        self.run_cli(["add", "srv", "-u", "a"], "one", "one")
        rc, _, err = self.run_cli(["add", "srv", "-u", "b"], "two", "two")
        self.assertEqual(rc, 1)
        self.assertIn("exists", err)
        self.assertEqual(self.run_cli(["add", "srv", "-u", "b", "--force"], "two", "two")[0], 0)
        self.assertEqual(len(self.db()), 1)
        got = json.loads(self.run_cli(["get", "srv", "--json"])[1])
        self.assertEqual((got["username"], got["password"]), ("b", "two"))

    def test_unusual_characters_survive(self):
        self.run_cli(["add", "bänk €", "-u", 'ü"ser', "--notes", 'line "one"\nline two'], "pä\"ss'$ wörd", "pä\"ss'$ wörd")
        got = json.loads(self.run_cli(["get", "bänk €", "--json"])[1])
        self.assertEqual((got["name"], got["username"], got["password"]), ("bänk €", 'ü"ser', "pä\"ss'$ wörd"))
        self.assertEqual([r["name"] for r in json.loads(self.run_cli(["ls", "--json"])[1])], ["bänk €"])
        self.assertIn('line "one"\nline two', self.run_cli(["show", "bänk"])[1])

    def test_the_secret_is_only_handed_to_add_and_find_w(self):
        self.run_cli(["add", "srv"], "TOP-SECRET", "TOP-SECRET")
        self.run_cli(["get", "srv", "--json"])
        self.run_cli(["ls", "--json"])
        for argv in self.calls():
            if "TOP-SECRET" in argv:
                self.assertEqual(argv[0], "add-generic-password")

    def test_custom_keychain_file_is_passed_last(self):
        with mock.patch.dict(os.environ, {"REXPASS_KEYCHAIN": "/Users/x/other.keychain-db"}):
            self.run_cli(["add", "-g", "srv"])
            self.run_cli(["ls"])
        self.assertTrue(all(c[-1] == "/Users/x/other.keychain-db" for c in self.calls()))

    def test_line_break_in_password_is_refused(self):
        rc, _, err = self.run_cli(["add", "srv"], "a\nb", "a\nb")
        self.assertEqual(rc, 1)
        self.assertIn("line break", err)

    def test_no_locking_and_no_master_password(self):
        self.assertEqual(self.run_cli(["unlock"])[0], 0)
        rc, out, _ = self.run_cli(["lock"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("Not unlocked"))  # the Rex action then says there was nothing to lock
        self.assertEqual(self.run_cli(["status"])[0], 0)
        for cmd in (["init"], ["passwd"]):
            self.assertEqual(self.run_cli(cmd)[0], 1)

    def test_missing_security_command_is_explained(self):
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            rc, _, err = self.run_cli(["ls"])
        self.assertEqual(rc, 1)
        self.assertIn("only works on macOS", err)

    def test_attribute_parser_handles_the_documented_forms(self):
        a = backends.KeychainBackend._attr
        block = ('    "acct"<blob>="rexpass"\n    "cmmt"<blob>=<NULL>\n    "svce"<blob>=0x72657870617373 "x"\n'
                 '    "desc"<blob>="say \\"hi\\" {"k": "v"}"\n')
        self.assertEqual(a(block, "acct"), "rexpass")
        self.assertIsNone(a(block, "cmmt"))
        self.assertEqual(a(block, "svce"), "rexpass")
        self.assertEqual(a(block, "desc"), 'say \\"hi\\" {"k": "v"}')
        self.assertIsNone(a(block, "missing"))


if __name__ == "__main__":
    unittest.main()
