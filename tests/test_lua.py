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

FAKE_REX = """#!/usr/bin/env python3
import json, os, sys
stdin = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
with open(os.environ["FAKE_REX_LOG"], "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "stdin": stdin.decode()}) + "\\n")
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
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m rexpass "$@"\n')
        script.chmod(0o755)
        env = {
            "REXPASS_SOCK": str(self.sock),
            "REXPASS_VAULT": str(self.vault_path),
            "REXPASS_BIN": str(script),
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
            r = subprocess.run(argv, input=(o.get("stdin") or "").encode(), capture_output=True, timeout=20)
            res = {"ok": r.returncode == 0, "code": r.returncode,
                   "stdout": r.stdout.decode(), "stderr": r.stderr.decode()}
            self.exec_results.append((argv, res))
            return self.lua.table_from(res)

        def pick(opts):
            o = self._to_py(opts)
            self.pick_calls.append(o)
            return self.pick_answer(o["items"])

        def decode(s):
            return self._to_lua(json.loads(s))

        def log(*a):
            self.logs.append(" ".join(str(x) for x in a))

        g = self.lua.globals()
        g.py_exec, g.py_pick, g.py_decode, g.py_log = rex_exec, pick, decode, log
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
            rex.exec = py_exec
            rex.ui.pick = py_pick
            rex.json.decode = py_decode
            rex.log = py_log
        """)
        self.lua.execute(rexpass.lua_file().read_text())

    def run_action(self, name, **ctx):
        ctx = {"block_id": "block:7", "session_id": "sess1", **ctx}
        self.lua.globals().rex.actions[name].run(self.lua.table_from(ctx), self.lua.table_from({}))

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
        self.assertEqual(len(calls), 1)
        argv = calls[0]["argv"]
        self.assertEqual(argv[:3], ["split", "-s", "sess1"])
        self.assertIn("--split=below", argv)
        self.assertEqual(argv[-2:], [os.environ["REXPASS_BIN"], "unlock"])
        self.assertEqual(argv[argv.index("--") + 1:], [os.environ["REXPASS_BIN"], "unlock"])

    def test_locked_and_user_dismisses(self):
        self.run_action("rexpass_type")
        self.assertEqual(self.rex_calls(), [])

    def test_empty_vault_message(self):
        self.start_agent()
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        self.assertIn("empty", self.pick_calls[0]["items"][0]["title"].lower())
        self.assertEqual(self.rex_calls(), [])  # picking the info row does nothing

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
