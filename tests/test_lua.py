"""Runs rexpass/data/rexpass.lua in a real Lua 5.1 against a mock of the documented Rex API.

Mocked: rex.action / rex.ui.pick / rex.json / rex.log / rex.layout.block /
        rex.session.new_split / rex.block.call (record + scripted answers; the mocks also
        check the constraints the Rex docs give for their arguments).
Real:   rex.exec runs real subprocesses: the real rexpass CLI, talking to a real
        agent over a real socket. There is no `rex` command at all: the script must not need it.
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
CREATOR = "com.superlogical.terminal"  # owns terminal blocks: used for typing
FLAVOR = "com.superlogical.terminal.shell"  # what to create for a new pane


@unittest.skipIf(lua51 is None, "lupa not installed")
class LuaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.vault_path = t / "vault.json"
        self.sock = t / "agent.sock"
        bindir = t / "bin"
        bindir.mkdir()
        # REXPASS_BIN must be one executable path: a tiny wrapper around `python -m rexpass`.
        script = bindir / "rexpass"
        script.write_text(WRAPPER.format(py=sys.executable))
        script.chmod(0o755)
        self.bindir = bindir
        env = {
            "REXPASS_SOCK": str(self.sock),
            "REXPASS_VAULT": str(self.vault_path),
            "REXPASS_BIN": str(script),
        }
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        k = mock.patch.object(rexpass, "KDF", FAST)
        k.start()
        self.addCleanup(k.stop)
        self.vault = rexpass.Vault.create(self.vault_path, "m")
        self.exec_results = []  # (argv, result) of what Lua ran with rex.exec
        self.pick_calls = []
        self.pick_answer = lambda items: None
        self.input_calls = []  # prompts of rex.ui.input
        self.input_answers = []  # scripted replies; None = cancelled
        self.logs = []
        self.splits = []  # arguments of rex.session.new_split
        self.typed = []  # (creator, method, params) of rex.block.call
        self.focused = []  # arguments of rex.session.focus_block
        self.supported = {"write", "input"}  # terminal methods the pretend server has
        self.violations = []  # documented constraints that the script broke
        self.split_answer = lambda spec: self.lua.table_from({"block_ids": self.lua.table_from(["block:42"])})
        self.lua = lua51.LuaRuntime(unpack_returned_tuples=True)
        self._install_mock_rex()
        self.addCleanup(lambda: self.assertEqual(self.violations, []))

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

        def new_split(spec):
            s = self._to_py(spec)
            self.splits.append(s)
            # constraints from the rex.session.new_split docs
            if s.get("direction") not in ("horizontal", "vertical"):
                self.violations.append(f"bad direction {s.get('direction')!r}")
            if s.get("side") not in ("before", "after"):
                self.violations.append(f"bad side {s.get('side')!r}")
            ratio = s.get("ratio")
            if not (isinstance(ratio, (int, float)) and 0 < ratio < 1):
                self.violations.append(f"bad ratio {ratio!r}")
            if not isinstance(s.get("layout"), dict):
                self.violations.append("layout is required")
            if "anchor_id" in s and "window_id" in s:
                self.violations.append("anchor_id and window_id together")
            return self.split_answer(s)

        def focus_block(spec):
            s = self._to_py(spec)
            self.focused.append(s)
            if "block_id" not in s:
                self.violations.append("focus_block needs block_id")
            return self.lua.table_from({})

        def block_call(creator, method, params=None):
            p = self._to_py(params) if params else {}
            self.typed.append((creator, method, p))
            if creator != CREATOR:
                self.violations.append(f"unexpected creator {creator}")
            if method not in self.supported:
                return None, f"method not found: {method}"  # what a server without it answers
            if method == "write" and not isinstance(p.get("data"), str):
                self.violations.append(f"write needs a string `data`: {p!r}")
            for part in p.get("parts", []):
                if len([k for k in ("text", "paste", "key") if k in part]) != 1 or set(part) - {"text", "paste", "key"}:
                    self.violations.append(f"bad input part {part!r}")
            return self.lua.table_from({})

        def pick(opts):
            o = self._to_py(opts)
            self.pick_calls.append(o)
            return self.pick_answer(o["items"])

        def ui_input(opts):
            self.input_calls.append(self._to_py(opts))
            ans = self.input_answers.pop(0)
            return (ans,) if ans is not None else (None, "cancelled")

        def decode(s):
            return self._to_lua(json.loads(s))

        def log(*a):
            self.logs.append(" ".join(str(x) for x in a))

        g = self.lua.globals()
        g.py_exec, g.py_split, g.py_call, g.py_pick, g.py_decode, g.py_log, g.py_focus, g.py_input = \
            rex_exec, new_split, block_call, pick, decode, log, focus_block, ui_input
        self.lua.execute("""
            rex = { actions = {}, ui = {}, json = {}, layout = {}, session = {}, block = {} }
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
            -- rex.exec.start is deliberately absent: nothing here needs a background process.
            rex.exec = setmetatable({}, { __call = function(_, argv, opts) return py_exec(argv, opts) end })
            rex.ui.pick = py_pick
            rex.ui.input = py_input
            rex.json.decode = py_decode
            rex.log = py_log
            rex.layout.block = function(spec) return { block = spec } end
            rex.session.new_split = py_split
            rex.session.focus_block = py_focus
            rex.block.call = py_call
        """)
        self.M = self.lua.execute(rexpass.lua_file().read_text())

    def run_action(self, name, **ctx):
        ctx = {"block_id": "block:7", "session_id": "sess1", **ctx}
        self.lua.globals().rex.actions[name].run(self.lua.table_from(ctx), self.lua.table_from({}))

    def start_agent(self):
        server = rexpass.AgentServer(rexpass.Vault.open(self.vault_path, "m"), self.sock, 0)
        t = threading.Thread(target=server.serve, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(lambda: rexpass.agent_alive() and rexpass.agent_request("lock"))

    def stop_agent(self):
        rexpass.agent_request("lock")
        for _ in range(50):
            if not rexpass.agent_alive():
                return
            threading.Event().wait(0.1)
        self.fail("agent did not stop")

    def typed_data(self):
        """What was typed, per call (for the default `write` method)."""
        return [p["data"] for _, m, p in self.typed if m == "write"]

    def ui_and_logs(self):
        return json.dumps([self.pick_calls, self.logs])

    # ---- tests
    def test_all_actions_registered(self):
        names = set(self.lua.globals().rex.actions.keys())
        self.assertEqual(names, {"rexpass_type", "rexpass_type_enter", "rexpass_login",
                                 "rexpass_unlock", "rexpass_lock", "rexpass_add"})

    def test_type_password_end_to_end(self):
        self.vault.put("github", username="me", password="TOP-SECRET-pw", url="https://github.com")
        self.vault.put("bank", password="other")
        self.start_agent()
        self.pick_answer = lambda items: "github"
        self.run_action("rexpass_type")

        by_id = {i["id"]: i for i in self.pick_calls[0]["items"]}
        self.assertEqual(set(by_id), {"github", "bank"})
        self.assertEqual(by_id["github"]["subtitle"], "me")
        self.assertEqual(by_id["github"]["detail"], "https://github.com")
        self.assertNotIn("subtitle", by_id["bank"])  # empty fields are omitted, not ""
        # The password was typed with rex.block.call, into the focused block, without Enter...
        self.assertEqual(self.typed, [(CREATOR, "write", {"block_id": "block:7", "data": "TOP-SECRET-pw"})])
        # ...and it appears nowhere a person could see it.
        self.assertNotIn("TOP-SECRET-pw", self.ui_and_logs())
        self.assertEqual(len(self.pick_calls), 1)  # no error row either

    def test_only_rexpass_is_ever_executed(self):
        self.vault.put("srv", username="root", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.run_action("rexpass_login")
        self.assertEqual({argv[0] for argv, _ in self.exec_results}, {os.environ["REXPASS_BIN"]})
        self.assertEqual([argv[1:3] for argv, _ in self.exec_results],
                         [["--agent-only", "ls"], ["--agent-only", "get"]])

    def test_type_enter_and_login_variants(self):
        self.vault.put("srv", username="root", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.run_action("rexpass_type_enter")
        self.run_action("rexpass_login")
        self.assertEqual(self.typed_data(), ["pw1\r", "root\tpw1\r"])

    def test_login_without_username_skips_the_empty_text(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.run_action("rexpass_login")
        self.assertEqual(self.typed_data(), ["\tpw1\r"])

    def test_special_characters_pass_through_unchanged(self):
        pw = 'p"a\\s s\'$`\n\t€ü'
        self.vault.put("odd", password=pw)
        self.start_agent()
        self.pick_answer = lambda items: "odd"
        self.run_action("rexpass_type")
        self.assertEqual(self.typed_data(), [pw])

    def test_no_block_id_omits_target(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.globals().rex.actions["rexpass_type"].run(self.lua.table_from({}), self.lua.table_from({}))
        self.assertEqual(self.typed, [(CREATOR, "write", {"data": "pw1"})])  # Rex fills in the current block

    def test_cancelled_pick_types_nothing(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.run_action("rexpass_type")  # pick_answer -> nil
        self.assertEqual(self.typed, [])
        self.assertEqual([argv[2] for argv, _ in self.exec_results], ["ls"])  # no `get`: the secret is never fetched

    def test_locked_offers_unlock_and_opens_pane(self):
        self.vault.put("srv", password="pw1")  # no agent running
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        items = self.pick_calls[0]["items"]
        self.assertEqual(len(items), 1)
        self.assertIn("locked", items[0]["title"].lower())
        self.assertEqual(len(self.splits), 1)
        s = self.splits[0]
        self.assertEqual((s["session_id"], s["anchor_id"]), ("sess1", "block:7"))
        self.assertEqual((s["direction"], s["side"], s["ratio"]), ("vertical", "after", 0.75))
        self.assertIs(s["focus"], True)  # the new pane gets focus
        self.assertEqual(s["layout"], {"block": {
            "flavor": FLAVOR,
            "options": {"command": [os.environ["REXPASS_BIN"], "unlock", "--hold"]}}})
        self.assertEqual(len(self.pick_calls), 1)  # no error row

    def test_new_pane_is_focused_again_as_the_last_step(self):
        self.run_action("rexpass_unlock")
        self.assertEqual(self.focused, [{"block_id": "block:42", "session_id": "sess1"}])

    def test_focus_without_session_leaves_it_to_rex(self):
        self.lua.globals().rex.actions["rexpass_unlock"].run(self.lua.table_from({}), self.lua.table_from({}))
        self.assertEqual(self.focused, [{"block_id": "block:42"}])

    def test_focus_failures_are_only_logged(self):
        for broken in ('function() return nil, "no such block" end', 'function() error("boom") end'):
            self.lua.execute("rex.session.focus_block = " + broken)
            self.run_action("rexpass_unlock")
        self.assertEqual(self.pick_calls, [])  # the pane did open, so nothing to complain about
        self.assertEqual(len([l for l in self.logs if "could not focus" in l]), 2)

    def test_split_without_block_ids_is_tolerated(self):
        self.split_answer = lambda spec: self.lua.table_from({})
        self.run_action("rexpass_unlock")
        self.assertEqual((self.focused, self.pick_calls), ([], []))
        self.assertTrue(any("not focused again" in l for l in self.logs))

    # ---- adding an entry: name/user in the palette, the password in a masked pane

    def _pane_command(self):
        return self.splits[-1]["layout"]["block"]["options"]["command"]

    def test_add_entry_with_generated_password(self):
        self.input_answers = ["  github-work ", "me@example.com"]
        self.pick_answer = lambda items: "__rexpass_generate"
        self.run_action("rexpass_add")
        self.assertEqual(len(self.input_calls), 2)  # no URL question
        self.assertTrue(all("title" in c for c in self.input_calls))
        self.assertEqual(self._pane_command(), [
            os.environ["REXPASS_BIN"], "add", "--hold", "-u", "me@example.com",
            "-g", "--", "github-work"])
        self.assertEqual(self.splits[-1]["focus"], True)
        self.assertEqual(self.focused[-1]["block_id"], "block:42")

    def test_add_entry_with_typed_password_has_no_generate_flag(self):
        self.input_answers = ["site", ""]
        self.pick_answer = lambda items: "__rexpass_type_it"
        self.run_action("rexpass_add")
        # an empty username is left out; the password is never asked in the palette
        self.assertEqual(self._pane_command(), [os.environ["REXPASS_BIN"], "add", "--hold", "--", "site"])

    def test_add_entry_keeps_odd_names_as_one_argument(self):
        self.input_answers = ["--force; rm -rf", ""]
        self.pick_answer = lambda items: "__rexpass_type_it"
        self.run_action("rexpass_add")
        self.assertEqual(self._pane_command()[-2:], ["--", "--force; rm -rf"])

    def test_add_entry_cancel_at_any_step_opens_nothing(self):
        for answers in ([None], ["a", None], ["a", ""]):  # the last: cancelled at the pick
            self.input_calls.clear()
            self.input_answers = list(answers)
            self.run_action("rexpass_add")  # pick_answer -> nil
        self.assertEqual(self.splits, [])
        self.assertEqual(len(self.input_calls), 2)  # the last scenario asked everything

    def test_add_entry_needs_a_name(self):
        self.input_answers = [""]
        self.run_action("rexpass_add")
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "An entry needs a name")
        self.assertEqual(len(self.input_calls), 1)  # did not go on asking
        self.assertEqual(self.splits, [])

    def test_add_entry_pane_failure_is_shown(self):
        self.input_answers = ["a", ""]
        self.split_answer = lambda spec: (None, "no such session")
        answers = iter(["__rexpass_generate", None])
        self.pick_answer = lambda items: next(answers)
        self.run_action("rexpass_add")
        row = self.pick_calls[-1]["items"][0]
        self.assertEqual(row["title"], "Could not open the add pane")
        self.assertIn("no such session", row["subtitle"])

    def test_add_entry_prompt_that_returns_nothing_without_reason_counts_as_empty(self):
        self.lua.execute('''
          local answers = { "a", false }
          rex.ui.input = function() local v = table.remove(answers, 1); if v then return v end end
        ''')
        self.pick_answer = lambda items: "__rexpass_type_it"
        self.run_action("rexpass_add")
        self.assertEqual(self._pane_command()[-1], "a")

    def test_split_placement_is_configurable(self):
        self.M.split = self.lua.table_from({"direction": "horizontal", "side": "before", "ratio": 0.25})
        self.run_action("rexpass_unlock")
        s = self.splits[0]
        self.assertEqual((s["direction"], s["side"], s["ratio"]), ("horizontal", "before", 0.25))

    def test_split_without_context_has_no_targets(self):
        self.lua.globals().rex.actions["rexpass_unlock"].run(self.lua.table_from({}), self.lua.table_from({}))
        s = self.splits[0]
        self.assertNotIn("session_id", s)
        self.assertNotIn("anchor_id", s)

    def test_locked_and_user_dismisses(self):
        self.run_action("rexpass_type")
        self.assertEqual(self.splits, [])

    def test_empty_vault_message(self):
        self.start_agent()
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        self.assertIn("empty", self.pick_calls[0]["items"][0]["title"].lower())
        self.assertEqual((self.typed, self.splits), ([], []))  # picking the info row does nothing

    def test_missing_vault_is_not_reported_as_locked(self):
        self.vault_path.unlink()  # `rexpass init` was never run
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        row = self.pick_calls[0]["items"][0]
        self.assertEqual(row["title"], "rexpass failed")
        self.assertIn("rexpass init", row["subtitle"])
        self.assertEqual(self.splits, [])  # and no pointless unlock pane

    def test_unlock_action(self):
        self.run_action("rexpass_unlock")
        self.assertEqual(len(self.splits), 1)
        self.assertEqual(self.pick_calls, [])

    def test_lock_action_confirms_when_it_locked(self):
        self.start_agent()
        self.run_action("rexpass_lock")
        self.assertEqual(len(self.pick_calls), 1)
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "The vault is locked")
        self.assertEqual(self.logs, [])  # a confirmation is not an error

    def test_lock_action_says_when_there_was_nothing_to_lock(self):
        self.run_action("rexpass_lock")  # no agent
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "The vault was not unlocked")

    def test_lock_action_failure_is_an_error_row(self):
        self.lua.execute('rex.exec = function() return nil, "no such file" end')
        self.run_action("rexpass_lock")
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "Could not lock the vault")

    def test_lock_action_stops_agent(self):
        self.start_agent()
        self.assertTrue(rexpass.agent_alive())
        self.run_action("rexpass_lock")
        for _ in range(50):
            if not rexpass.agent_alive():
                break
            threading.Event().wait(0.1)
        self.assertFalse(rexpass.agent_alive())

    # ---- finding rexpass when PATH is minimal (a Rex server started from the desktop)

    def _minimal_world(self, *, rexpass_in=None, shell=None):
        """HOME with rexpass in `rexpass_in`, PATH reduced to /usr/bin:/bin, no overrides."""
        home = Path(self.tmp.name) / "home"
        home.mkdir(exist_ok=True)
        if rexpass_in:
            folder = Path(rexpass_in)
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "rexpass").write_text(WRAPPER.format(py=sys.executable))
            (folder / "rexpass").chmod(0o755)
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "SHELL": shell or "/bin/false"}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("REXPASS_BIN", None)
        self.vault.put("srv", username="root", password="pw-minimal")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        return home, self.lua.execute(rexpass.lua_file().read_text())  # fresh module, fresh cache

    def test_finds_rexpass_in_local_bin_with_minimal_path(self):
        home = Path(self.tmp.name) / "home"
        self._minimal_world(rexpass_in=home / ".local" / "bin")
        self.run_action("rexpass_type")
        self.assertEqual(self.typed_data(), ["pw-minimal"])

    def test_module_setting_overrides_discovery(self):
        odd = Path(self.tmp.name) / "odd"
        _, M = self._minimal_world(rexpass_in=odd)
        M.bin = str(odd / "rexpass")
        self.run_action("rexpass_type")
        self.assertEqual(self.typed_data(), ["pw-minimal"])

    def test_falls_back_to_login_shell_lookup(self):
        odd = Path(self.tmp.name) / "somewhere" / "deep"
        fake_shell = Path(self.tmp.name) / "fakeshell"
        fake_shell.write_text(
            "#!/bin/sh\n"
            '[ "$1" = "-lic" ] || exit 2\n'
            'case "$2" in\n'
            f'  "command -v rexpass") echo "{odd}/rexpass";;\n'
            'esac\n')
        fake_shell.chmod(0o755)
        self._minimal_world(rexpass_in=odd, shell=str(fake_shell))
        self.run_action("rexpass_type")
        self.assertEqual(self.typed_data(), ["pw-minimal"])

    def test_not_found_anywhere_reports_what_was_tried(self):
        self._minimal_world()  # nothing installed, login shell finds nothing
        self.run_action("rexpass_type")
        item = self.pick_calls[0]["items"][0]
        self.assertIn("Cannot run rexpass", item["title"])
        self.assertIn("tried: rexpass", item["subtitle"])
        self.assertEqual(self.typed, [])

    def test_unlock_pane_uses_discovered_rexpass(self):
        home = Path(self.tmp.name) / "home"
        self._minimal_world(rexpass_in=home / ".local" / "bin")
        self.stop_agent()  # locked -> picking the row opens the pane
        self.pick_answer = lambda items: items[0]["id"]
        self.run_action("rexpass_type")
        cmd = self.splits[0]["layout"]["block"]["options"]["command"]
        self.assertEqual(cmd, [str(home / ".local" / "bin" / "rexpass"), "unlock", "--hold"])

    def test_setup_without_options_changes_nothing(self):
        M = self.lua.execute(rexpass.lua_file().read_text())
        before = (M.bin, M.creator, M.flavor, M.split.direction, M.split.ratio)
        same = self.lua.eval("function(a, b) return a == b end")
        self.assertTrue(same(M.setup(), M))  # works with no argument, returns the module
        M.setup(self.lua.table_from({}))
        self.assertEqual((M.bin, M.creator, M.flavor, M.split.direction, M.split.ratio), before)

    def test_setup_applies_options(self):
        odd = Path(self.tmp.name) / "odd" / "rexpass"
        self.M.setup(self.lua.table_from({
            "bin": str(odd), "flavor": "x.shell", "creator": "x", "methods": self.lua.table_from(["input"]),
            "split": self.lua.table_from({"ratio": 0.3})}))
        self.assertEqual((self.M.flavor, self.M.creator, self.M.split.ratio, self.M.split.direction),
                         ("x.shell", "x", 0.3, "vertical"))  # split is merged, not replaced
        self.run_action("rexpass_unlock")
        self.assertEqual(self.splits[0]["layout"]["block"]["flavor"], "x.shell")
        self.assertEqual(self.splits[0]["layout"]["block"]["options"]["command"][0], str(odd))
        self.assertEqual(self.splits[0]["ratio"], 0.3)

    def test_loading_binds_no_keys(self):
        """Plugin rule: never bind a key unless the user asks. (Loading must not even try.)"""
        self.lua.execute('rex.bind = function() error("rexpass must not bind keys") end')
        self.lua.execute(rexpass.lua_file().read_text())

    def test_module_exposes_settings(self):
        M = self.lua.execute(rexpass.lua_file().read_text())
        self.assertEqual(M.bin, os.environ["REXPASS_BIN"])
        self.assertEqual(M.flavor, FLAVOR)
        self.assertEqual(M.split.direction, "vertical")
        self.assertEqual(M.creator, CREATOR)

    # ---- failures are shown to the user instead of vanishing into the log

    def _locked_and_pick_unlock(self):
        self.pick_answer = lambda items: items[0]["id"]  # locked -> pick the unlock row

    def test_failing_split_is_shown(self):
        self.split_answer = lambda spec: (None, "no such session")
        self._locked_and_pick_unlock()
        self.run_action("rexpass_type")
        self.assertEqual(len(self.pick_calls), 2)
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not open the unlock pane")
        self.assertIn("no such session", row["subtitle"])
        self.assertTrue(any("unlock pane" in l for l in self.logs))

    def test_raising_split_is_shown(self):
        self.lua.execute('rex.session.new_split = function() error("layout is invalid") end')
        self.run_action("rexpass_unlock")
        row = self.pick_calls[0]["items"][0]
        self.assertEqual(row["title"], "Could not open the unlock pane")
        self.assertIn("layout is invalid", row["subtitle"])

    def test_unlock_action_shows_failure(self):
        self.split_answer = lambda spec: (None, "boom")
        self.run_action("rexpass_unlock")
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "Could not open the unlock pane")

    def test_split_returning_nothing_is_an_error_not_a_crash(self):
        self.lua.execute("rex.session.new_split = function() end")
        self.run_action("rexpass_unlock")
        self.assertEqual(self.pick_calls[0]["items"][0]["title"], "Could not open the unlock pane")

    def test_failing_type_is_shown_without_the_password(self):
        self.vault.put("srv", password="SECRET-NOT-IN-UI")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.execute('rex.block.call = function() return nil, "pane is gone" end')
        self.run_action("rexpass_type")
        self.assertEqual(len(self.pick_calls), 2)
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not type the password")
        self.assertIn("pane is gone", row["subtitle"])
        self.assertNotIn("SECRET-NOT-IN-UI", self.ui_and_logs())

    def test_error_text_that_echoes_the_password_is_scrubbed(self):
        self.vault.put("srv", password="SECRET-NOT-IN-UI")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.execute('''
          rex.block.call = function(c, m, p)
            error("invalid input " .. p.data .. " (and again " .. p.data .. ")")
          end
        ''')
        self.run_action("rexpass_type")
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not type the password")
        self.assertIn("invalid input ***", row["subtitle"])
        self.assertNotIn("SECRET-NOT-IN-UI", self.ui_and_logs())

    def test_falls_back_to_input_when_write_is_missing(self):
        self.vault.put("srv", username="root", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.supported = {"input"}
        self.run_action("rexpass_login")
        self.assertEqual([m for _, m, _ in self.typed], ["write", "input"])
        self.assertEqual(self.typed[1][2]["parts"],
                         [{"text": "root"}, {"key": "tab"}, {"text": "pw1"}, {"key": "enter"}])
        self.assertEqual(len(self.pick_calls), 1)  # typed fine, no error row

    def test_input_without_username_has_no_empty_text_part(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.supported = {"input"}
        self.run_action("rexpass_login")
        self.assertEqual(self.typed[-1][2]["parts"], [{"key": "tab"}, {"text": "pw1"}, {"key": "enter"}])

    def test_no_typing_method_available_lists_what_was_tried(self):
        self.vault.put("srv", password="SECRET-NOT-IN-UI")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.supported = set()
        self.run_action("rexpass_type")
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not type the password")
        self.assertIn("write: method not found: write", row["subtitle"])
        self.assertIn("input: method not found: input", row["subtitle"])
        self.assertIn("rex block inspect", row["detail"])
        self.assertNotIn("SECRET-NOT-IN-UI", self.ui_and_logs())

    def test_a_real_failure_is_not_retried_with_another_method(self):
        """Typing the password twice would be worse than failing."""
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.execute('rex.block.call = function() return nil, "pane is gone" end')
        self.run_action("rexpass_type")
        self.assertEqual(self.pick_calls[1]["items"][0]["subtitle"], "write: pane is gone")

    def test_method_order_is_configurable(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.M.methods = self.lua.table_from(["input"])
        self.run_action("rexpass_type")
        self.assertEqual([m for _, m, _ in self.typed], ["input"])

    def test_block_call_returning_nothing_means_success(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.execute("rex.block.call = function() end")
        self.run_action("rexpass_type")
        self.assertEqual(len(self.pick_calls), 1)  # no error row

    def test_get_failing_after_listing_is_shown(self):
        """The agent can lock or die between the list and the get."""
        self.vault.put("srv", password="pw1")
        self.start_agent()

        def answer(items):
            if rexpass.agent_alive():  # the second pick is the error row
                self.stop_agent()
            return "srv"
        self.pick_answer = answer
        self.run_action("rexpass_type")
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not get the password")
        self.assertEqual(self.typed, [])

    def test_get_output_is_never_shown_even_if_the_command_fails(self):
        self.vault.put("srv", password="SECRET-NOT-IN-UI")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.execute('''
          local real = rex.exec
          rex.exec = function(argv, opts)
            if argv[3] == "get" then
              return { ok = false, code = 1, stdout = '{"password": "SECRET-NOT-IN-UI"}', stderr = "" }
            end
            return real(argv, opts)
          end
        ''')
        self.run_action("rexpass_type")
        row = self.pick_calls[1]["items"][0]
        self.assertEqual((row["title"], row["subtitle"]), ("Could not get the password", "exit code 1"))
        self.assertNotIn("SECRET-NOT-IN-UI", self.ui_and_logs())

    def test_garbage_from_get_is_reported(self):
        self.vault.put("srv", password="pw1")
        self.start_agent()
        self.pick_answer = lambda items: "srv"
        self.lua.execute('''
          local real = rex.exec
          rex.exec = function(argv, opts)
            if argv[3] == "get" then return { ok = true, code = 0, stdout = "not json", stderr = "" } end
            return real(argv, opts)
          end
          rex.json.decode = function(s)
            if s == "not json" then error("bad json") end
            return py_decode(s)
          end
        ''')
        self.run_action("rexpass_type")
        row = self.pick_calls[1]["items"][0]
        self.assertEqual(row["title"], "Could not get the password")
        self.assertEqual(self.typed, [])

    def test_rexpass_binary_missing_is_reported_not_crashed(self):
        with mock.patch.dict(os.environ, {"REXPASS_BIN": "/nonexistent/rexpass"}):
            self.lua.execute(rexpass.lua_file().read_text())  # re-read BIN
            # rex.exec of a missing binary: real Rex returns `nil, err`.
            self.lua.execute('rex.exec = function() return nil, "no such file" end')
            self.run_action("rexpass_type")
        self.assertIn("Cannot run rexpass", self.pick_calls[0]["items"][0]["title"])


def lupa_is_table(v):
    return hasattr(v, "keys") and hasattr(v, "values") and not isinstance(v, (dict, list))


if __name__ == "__main__":
    unittest.main()
