"""Runs rex/rexpass.lua in a real Lua 5.1 against a mock of the documented Rex API.

Mocked: rex.action / rex.ui.pick / rex.json / rex.log (record + scripted answers).
Real:   rex.exec runs real subprocesses: the real rexpass CLI, talking to a real
        agent over a real socket. `rex` itself is a stub that logs argv + stdin.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

try:
    from lupa import lua51
except ImportError:  # pragma: no cover
    lua51 = None

from rexpass import cli as rexpass
FAST = {"name": "scrypt", "n": 2**10, "r": 8, "p": 1}

WRAPPER = '#!/bin/sh\nexec "{py}" -m rexpass "$@"\n'

FAKE_REX = """#!/usr/bin/env python3
import json, os, sys
stdin = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
with open(os.environ["FAKE_REX_LOG"], "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "stdin": stdin.decode()}) + "\\n")
if os.environ.get("FAKE_REX_FAIL"):
    sys.stderr.write(os.environ["FAKE_REX_FAIL"] + "\\n")
    sys.exit(1)
if sys.argv[1:2] == ["split"] and "--json" in sys.argv:
    print(os.environ.get("FAKE_REX_OUT", '{"block_ids": ["block:42"], "window_id": "win:1"}'))
"""


@unittest.skipIf(lua51 is None, "lupa not installed")
class LuaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.vault_path = t / "vault.json"
        self.sock = t / "agent.sock"
        self.log = t / "rex.log"
        bindir = t / "bin"
        bindir.mkdir()
        (bindir / "rex").write_text(FAKE_REX)
        (bindir / "rex").chmod(0o755)
        # REXPASS_BIN must be one executable path: a tiny wrapper around `python -m rexpass`.
        script = bindir / "rexpass"
        script.write_text(WRAPPER.format(py=sys.executable))
        script.chmod(0o755)
        self.bindir = bindir
        env = {
            "REXPASS_SOCK": str(self.sock),
            "REXPASS_VAULT": str(self.vault_path),
            "REXPASS_BIN": str(script),
            "REXPASS_REX": str(bindir / "rex"),
            "FAKE_REX_LOG": str(self.log),
            "PATH": f"{bindir}:{os.environ['PATH']}",
        }
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        k = mock.patch.object(rexpass, "KDF", FAST)
        k.start()
        self.addCleanup(k.stop)
        self.vault = rexpass.Vault.create(self.vault_path, "m")
        self.exec_results = []  # what Lua saw from rex.exec
        self.started, self.procs = [], []  # rex.exec.start calls and their processes
        self.pick_calls = []
        self.pick_answer = lambda items: None
        self.logs = []
        self.lua = lua51.LuaRuntime(unpack_returned_tuples=True)
        self._install_mock_rex()

    # ---- helpers
    def _to_lua(self, v):
        if isinstance(v, dict):
            return self.lua.table_from({k: self._to_lua(x) for k, x in v.items()})
        if isinstance(v, list):
            return self.lua.table_from([self._to_lua(x) for x in v])
        return v

    def _to_py(self, v):
        if lupa_is_table(v):
            keys = list(v.keys())
            if keys and all(isinstance(k, int) for k in keys):
                return [self._to_py(v[k]) for k in sorted(keys)]
            return {k: self._to_py(v[k]) for k in keys}
        return v

    def _install_mock_rex(self):
        def rex_exec(argv, opts=None):
            argv = [str(a) for a in self._to_py(argv)]
            o = self._to_py(opts) if opts else {}
            env = {**os.environ, **{k: str(v) for k, v in (o.get("env") or {}).items()}}
            try:
                r = subprocess.run(argv, input=(o.get("stdin") or "").encode(), capture_output=True,
                                   timeout=20, env=env)
            except FileNotFoundError as e:
                self.exec_results.append((argv, {"error": str(e)}))
                return None, str(e)
            res = {"ok": r.returncode == 0, "code": r.returncode,
                   "stdout": r.stdout.decode(), "stderr": r.stderr.decode()}
            self.exec_results.append((argv, res))
            return self.lua.table_from(res)

        def rex_exec_start(argv, opts=None):
            argv = [str(a) for a in self._to_py(argv)]
            o = self._to_py(opts) if opts else {}
            # Real Rex stops non-detached commands when the action returns; require detach like the docs.
            assert o.get("detach") is True, "rex.exec.start without detach=true would be killed"
            env = {**os.environ, **{k: str(v) for k, v in (o.get("env") or {}).items()}}
            self.started.append((argv, o))
            self.procs.append(subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
                                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            return self.lua.table_from({})

        def pick(opts):
            o = self._to_py(opts)
            self.pick_calls.append(o)
            return self.pick_answer(o["items"])

        def decode(s):
            return self._to_lua(json.loads(s))

        def log(*a):
            self.logs.append(" ".join(str(x) for x in a))

        g = self.lua.globals()
        g.py_exec, g.py_start, g.py_pick, g.py_decode, g.py_log = rex_exec, rex_exec_start, pick, decode, log
        self.lua.execute("""
            rex = { actions = {}, ui = {}, json = {} }
            rex.action = function(d)
              assert(type(d.name) == "string" and d.name:match("^[a-z0-9_]+$"), "bad action name")
              assert(type(d.title) == "string", "title required")
              assert(type(d.run) == "function", "run required")
              -- Real Rex rejects non-string text fields (field 'keywords' must be a string).
              for _, f in ipairs({ "description", "category", "keywords" }) do
                assert(d[f] == nil or type(d[f]) == "string",
                       "rex.action: field '" .. f .. "' must be a string, got " .. type(d[f]))
              end
              rex.actions[d.name] = d
            end
            rex.exec = setmetatable({ start = py_start }, { __call = function(_, argv, opts) return py_exec(argv, opts) end })
            rex.ui.pick = py_pick
            rex.json.decode = py_decode
            rex.log = py_log
        """)
        self.M = self.lua.execute(rexpass.lua_file().read_text())

    def run_action(self, name, **ctx):
        ctx = {"block_id": "block:7", "session_id": "sess1", **ctx}
        self.lua.globals().rex.actions[name].run(self.lua.table_from(ctx), self.lua.table_from({}))
        self.wait_background()

    def wait_background(self):
        """Let detached commands (the delayed focus) finish before looking at what rex was asked to do."""
        for p in self.procs:
            p.wait(10)
        self.procs.clear()

    def rex_calls(self):
        if not self.log.exists():
            return []
        return [json.loads(l) for l in self.log.read_text().splitlines()]

    def start_agent(self):
        server = rexpass.AgentServer(rexpass.Vault.open(self.vault_path, "m"), self.sock, 0)
        t = threading.Thread(target=server.serve, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(lambda: rexpass.agent_alive() and rexpass.agent_request("lock"))

    # ---- tests
    def test_all_actions_registered(self):
        names = set(self.lua.globals().rex.actions.keys())
        self.assertEqual(names, {"rexpass_type", "rexpass_type_enter", "rexpass_login",
                                 "rexpass_unlock", "rexpass_lock"})

    def test_type_password_end_to_end(self):
        self.vault.put("github", username="me", password="TOP-SECRET-pw", url="https://github.com")
        self.vault.put("bank", password="other")
        self.start_agent()
        self.pick_answer = lambda items: "github"
        self.run_action("rexpass_type")

        items = self.pick_calls[0]["items"]
        by_id = {i["id"]: i for i in items}
        self.assertEqual(set(by_id), {"github", "bank"})
        self.assertEqual(by_id["github"]["subtitle"], "me")
        self.assertEqual(by_id["github"]["detail"], "https://github.com")
        self.assertNotIn("subtitle", by_id["bank"])  # empty fields are omitted, not ""
        # The password was delivered to rex over stdin, to the focused block, without Enter...
        self.assertEqual(self.rex_calls(), [{"argv": ["send", "-b", "block:7"], "stdin": "TOP-SECRET-pw"}])
        # ...and Lua never saw it, in the picker, in exec results, or in logs.
        blob = json.dumps([self.pick_calls, self.exec_results, self.logs])
        self.assertNotIn("TOP-SECRET-pw", blob)

    def test_type_enter_and_login_variants(self):
        self.vault.put("srv", username="root", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.run_action("rexpass_type_enter")
        self.run_action("rexpass_login")
        self.assertEqual([c["stdin"] for c in self.rex_calls()], ["pw1\n", "root\t", "pw1\n"])

    def test_no_block_id_omits_target(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.globals().rex.actions["rexpass_type"].run(self.lua.table_from({}), self.lua.table_from({}))
        self.assertEqual(self.rex_calls()[0]["argv"], ["send"])

    def test_cancelled_pick_types_nothing(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.run_action("rexpass_type")  # pick_answer -> nil
        self.assertEqual(self.rex_calls(), [])

    def test_locked_offers_unlock_and_opens_pane(self):
        self.vault.put("srv", password="pw1")  # no agent running
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        items = self.pick_calls[0]["items"]
        self.assertEqual(len(items), 1)
        self.assertIn("locked", items[0]["title"].lower())
        calls = self.rex_calls()
        self.assertEqual(len(calls), 2)  # the split, then the delayed focus
        argv = calls[0]["argv"]
        self.assertEqual(argv[:3], ["split", "-s", "sess1"])
        self.assertIn("--json", argv)
        self.assertIn("--split=below", argv)
        self.assertEqual(argv[-3:], [os.environ["REXPASS_BIN"], "unlock", "--hold"])
        self.assertEqual(argv[argv.index("--") + 1:], [os.environ["REXPASS_BIN"], "unlock", "--hold"])

    def test_locked_and_user_dismisses(self):
        self.run_action("rexpass_type")
        self.assertEqual(self.rex_calls(), [])

    def test_empty_vault_message(self):
        self.start_agent()
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        self.assertIn("empty", self.pick_calls[0]["items"][0]["title"].lower())
        self.assertEqual(self.rex_calls(), [])  # picking the info row does nothing

    def test_missing_vault_is_not_reported_as_locked(self):
        self.vault_path.unlink()  # `rexpass init` was never run
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        row = self.pick_calls[0]["items"][0]
        self.assertEqual(row["title"], "rexpass failed")
        self.assertIn("rexpass init", row["subtitle"])
        self.assertEqual(self.rex_calls(), [])  # and no pointless unlock pane

    def test_unlock_action(self):
        self.run_action("rexpass_unlock")
        self.assertEqual(self.rex_calls()[0]["argv"][:3], ["split", "-s", "sess1"])

    def test_lock_action_stops_agent(self):
        self.start_agent()
        self.assertTrue(rexpass.agent_alive())
        self.run_action("rexpass_lock")
        for _ in range(50):
            if not rexpass.agent_alive():
                break
            threading.Event().wait(0.1)
        self.assertFalse(rexpass.agent_alive())

    # ---- finding rexpass and rex when PATH is minimal (a Rex server started from the desktop)

    def _minimal_world(self, *, rexpass_in=None, rex_in=None, shell=None):
        """HOME with the programs in `rexpass_in`/`rex_in`, PATH reduced to /usr/bin:/bin, no overrides."""
        home = Path(self.tmp.name) / "home"
        home.mkdir(exist_ok=True)
        for folder, name, text in ((rexpass_in, "rexpass", WRAPPER.format(py=sys.executable)),
                                   (rex_in, "rex", FAKE_REX)):
            if folder:
                folder = Path(folder)
                folder.mkdir(parents=True, exist_ok=True)
                (folder / name).write_text(text)
                (folder / name).chmod(0o755)
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "SHELL": shell or "/bin/false"}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("REXPASS_BIN", None)
        os.environ.pop("REXPASS_REX", None)
        self.vault.put("srv", username="root", password="pw-minimal")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        return home, self.lua.execute(rexpass.lua_file().read_text())  # fresh module, fresh cache

    def test_finds_programs_in_local_bin_with_minimal_path(self):
        home = Path(self.tmp.name) / "home"
        self._minimal_world(rexpass_in=home / ".local" / "bin", rex_in=home / ".local" / "bin")
        self.run_action("rexpass_type")
        # rexpass was found in ~/.local/bin, and its own `rex send` was found via the PATH Lua passed on
        self.assertEqual(self.rex_calls(), [{"argv": ["send", "-b", "block:7"], "stdin": "pw-minimal"}])

    def test_finds_homebrew_style_folder_for_rex(self):
        home = Path(self.tmp.name) / "home"
        other = Path(self.tmp.name) / "elsewhere"  # not a well-known folder: pinned via module setting
        _, M = self._minimal_world(rexpass_in=home / ".local" / "bin", rex_in=other)
        M.rex = str(other / "rex")
        self.run_action("rexpass_type")
        self.assertEqual(self.rex_calls()[0]["stdin"], "pw-minimal")

    def test_module_settings_override_discovery(self):
        odd = Path(self.tmp.name) / "odd"
        _, M = self._minimal_world(rexpass_in=odd, rex_in=odd)
        M.bin, M.rex = str(odd / "rexpass"), str(odd / "rex")
        self.run_action("rexpass_type")
        self.assertEqual(self.rex_calls()[0]["stdin"], "pw-minimal")

    def test_falls_back_to_login_shell_lookup(self):
        odd = Path(self.tmp.name) / "somewhere" / "deep"
        fake_shell = Path(self.tmp.name) / "fakeshell"
        fake_shell.write_text(
            "#!/bin/sh\n"
            f'[ "$1" = "-lic" ] || exit 2\n'
            f'case "$2" in\n'
            f'  "command -v rexpass") echo "{odd}/rexpass";;\n'
            f'  "command -v rex") echo "{odd}/rex";;\n'
            f'esac\n')
        fake_shell.chmod(0o755)
        self._minimal_world(rexpass_in=odd, rex_in=odd, shell=str(fake_shell))
        self.run_action("rexpass_type")
        self.assertEqual(self.rex_calls()[0]["stdin"], "pw-minimal")

    def test_not_found_anywhere_reports_what_was_tried(self):
        self._minimal_world()  # nothing installed, login shell finds nothing
        self.run_action("rexpass_type")
        item = self.pick_calls[0]["items"][0]
        self.assertIn("Cannot run rexpass", item["title"])
        self.assertIn("tried: rexpass", item["subtitle"])
        self.assertEqual(self.rex_calls(), [])

    def test_unlock_pane_uses_discovered_rex_and_rexpass(self):
        home = Path(self.tmp.name) / "home"
        self._minimal_world(rexpass_in=home / ".local" / "bin", rex_in=home / ".local" / "bin")
        self.lua.globals().rex.exec  # (mock already installed)
        # no agent -> locked -> picking the row opens the pane
        rexpass.agent_request("lock")
        for _ in range(50):
            if not rexpass.agent_alive():
                break
            threading.Event().wait(0.1)
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        argv = self.rex_calls()[0]["argv"]
        self.assertEqual(argv[:3], ["split", "-s", "sess1"])
        self.assertEqual(argv[-3:], [str(home / ".local" / "bin" / "rexpass"), "unlock", "--hold"])

    def test_module_exposes_settings(self):
        M = self.lua.execute(rexpass.lua_file().read_text())
        self.assertEqual(M.bin, os.environ["REXPASS_BIN"])
        self.assertEqual(M.rex, os.environ["REXPASS_REX"])

    # ---- failures are shown to the user instead of vanishing into the log

    def test_failing_split_is_shown(self):
        with mock.patch.dict(os.environ, {"FAKE_REX_FAIL": "error: no such session"}):
            self.pick_answer = lambda items: items[0]["id"]  # locked -> pick the unlock row
            self.run_action("rexpass_type")
        self.assertEqual(len(self.pick_calls), 2)
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not open the unlock pane")
        self.assertIn("no such session", row["subtitle"])
        self.assertIn("split", row["detail"])  # the command that was tried
        self.assertTrue(any("unlock pane" in l for l in self.logs))

    def test_unlock_action_shows_failure(self):
        with mock.patch.dict(os.environ, {"FAKE_REX_FAIL": "boom"}):
            self.run_action("rexpass_unlock")
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "Could not open the unlock pane")

    def test_rex_not_runnable_is_shown(self):
        with mock.patch.dict(os.environ, {"REXPASS_REX": "/nonexistent/rex"}):
            self.lua.execute(rexpass.lua_file().read_text())
            self.run_action("rexpass_unlock")
        row = self.pick_calls[0]["items"][0]
        self.assertEqual(row["title"], "Could not open the unlock pane")
        self.assertIn("/nonexistent/rex", row["detail"])

    def test_failing_type_is_shown_without_the_password(self):
        self.vault.put("srv", password="SECRET-NOT-IN-UI")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        with mock.patch.dict(os.environ, {"FAKE_REX_FAIL": "rex: connection refused"}):
            self.run_action("rexpass_type")
        self.assertEqual(len(self.pick_calls), 2)
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not type the password")
        self.assertIn("connection refused", row["subtitle"])
        self.assertNotIn("SECRET-NOT-IN-UI", json.dumps([self.pick_calls, self.logs]))

    # ---- the unlock pane gets focus even though closing the palette may hand focus back

    def test_unlock_pane_is_focused_after_the_palette_closes(self):
        self.run_action("rexpass_unlock")
        calls = self.rex_calls()
        self.assertEqual(calls[0]["argv"][:2], ["split", "-s"])
        self.assertEqual(calls[1]["argv"], ["block", "focus", "-s", "sess1", "block:42"])
        argv, opts = self.started[0]
        self.assertTrue(opts["detach"])  # outlives the action
        self.assertEqual(argv[:3], ["/bin/sh", "-c", 'sleep "$1"; shift; exec "$@"'])
        self.assertEqual(argv[4], "0.4")  # waits for the palette to close first

    def test_focus_delay_is_configurable(self):
        self.M.focus_delay = 0.01
        self.run_action("rexpass_unlock")
        self.assertEqual(self.started[0][0][4], "0.01")

    def test_unreadable_split_output_means_no_refocus_but_no_error_row(self):
        with mock.patch.dict(os.environ, {"FAKE_REX_OUT": "not json"}):
            self.run_action("rexpass_unlock")
        self.assertEqual([c["argv"][0] for c in self.rex_calls()], ["split"])  # no focus call
        self.assertEqual(self.pick_calls, [])  # the pane did open, so nothing to complain about
        self.assertTrue(any("not focused again" in l for l in self.logs))

    def test_missing_exec_start_is_tolerated(self):
        self.lua.execute('''
          rex.exec = function() return { ok = true, code = 0, stdout = '{"block_ids":["b1"]}', stderr = "" } end
        ''')
        self.run_action("rexpass_unlock")
        self.assertEqual(self.pick_calls, [])
        self.assertTrue(any("could not focus" in l for l in self.logs))

    def test_failed_split_does_not_try_to_focus(self):
        with mock.patch.dict(os.environ, {"FAKE_REX_FAIL": "boom"}):
            self.run_action("rexpass_unlock")
        self.assertEqual(self.started, [])

    def test_rexpass_binary_missing_is_reported_not_crashed(self):
        with mock.patch.dict(os.environ, {"REXPASS_BIN": "/nonexistent/rexpass"}):
            self.lua.execute(rexpass.lua_file().read_text())  # re-read BIN
            # rex.exec of a missing binary: our mock raises, so emulate real rex.exec's `nil, err`.
            self.lua.execute('rex.exec = function() return nil, "no such file" end')
            self.run_action("rexpass_type")
        self.assertIn("Cannot run rexpass", self.pick_calls[0]["items"][0]["title"])


def lupa_is_table(v):
    return hasattr(v, "keys") and hasattr(v, "values") and not isinstance(v, (dict, list))


if __name__ == "__main__":
    unittest.main()
