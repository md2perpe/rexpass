-- rexpass.lua: command-palette integration for Rex.
--
-- Install:
--   cp rexpass.lua ~/.config/rex/rexpass.lua
--   and add to ~/.config/rex/init.lua:
--       require("rexpass")
--       rex.bind("cmd+shift+p", "rexpass_type")        -- pick your own keys
--       rex.bind("cmd+shift+l", "rexpass_login")
--   then:  rex config check && rex config reload
--
-- Finding the programs: a Rex server started from the desktop has a minimal PATH
-- (/usr/bin:/bin:/usr/sbin:/sbin), so `rexpass` and `rex` are looked up in this order:
--   1. require("rexpass").bin / .rex, or the REXPASS_BIN / REXPASS_REX environment variables
--   2. ~/.local/bin, ~/bin, /opt/homebrew/bin, /usr/local/bin
--   3. your login shell (`$SHELL -lic 'command -v NAME'`)
--   4. the bare name, resolved through PATH
-- To pin them explicitly, in init.lua (before the actions are used):
--       local rp = require("rexpass")
--       rp.bin = "/Users/me/.local/bin/rexpass"
--       rp.rex = "/usr/local/bin/rex"
-- The directories of both are also put first on PATH for the `rexpass` child process, so
-- that `rexpass type` finds `rex send`.
-- Unlock the vault once with `rexpass unlock`, or just run the "rexpass: unlock" action.
--
-- Secrets never pass through Lua: the picker only sees entry names, usernames and
-- URLs. The chosen password is typed by `rexpass type`, which pipes it to `rex send`.
--
-- NOTE: written against the public Rex docs (rex.action, rex.ui.pick, rex.exec, ...).
-- It runs in Lua 5.1 against a mock of that API (see test_lua.py), but has not been
-- tried in a real Rex. Check it with `rex config check` before relying on it.

local M = {}
M.bin = os.getenv("REXPASS_BIN")
M.rex = os.getenv("REXPASS_REX")
-- Seconds to wait before focusing the unlock pane (so the palette has closed by then).
M.focus_delay = 0.4

local function file_exists(path)
  if not (io and io.open) then return false end
  local f = io.open(path, "r")
  if f then f:close() return true end
  return false
end

local cache = {}

-- Full path of `name`: configured value, well-known folders, login shell, else the bare name.
local function find(name, configured)
  if configured and configured ~= "" then return configured end
  if cache[name] then return cache[name] end

  local dirs = {}
  local home = os.getenv("HOME")
  if home and home ~= "" then
    dirs[#dirs + 1] = home .. "/.local/bin"
    dirs[#dirs + 1] = home .. "/bin"
  end
  for _, d in ipairs({ "/opt/homebrew/bin", "/usr/local/bin" }) do dirs[#dirs + 1] = d end
  for _, d in ipairs(dirs) do
    if file_exists(d .. "/" .. name) then
      cache[name] = d .. "/" .. name
      return cache[name]
    end
  end

  -- Last resort: ask the login shell (it reads .zprofile/.zshrc, where PATH is usually set).
  local sh = os.getenv("SHELL")
  if not sh or sh == "" then sh = "/bin/zsh" end
  local r = rex.exec({ sh, "-lic", "command -v " .. name }, { timeout = 5 })
  if r and r.ok then
    for line in (r.stdout or ""):gmatch("[^\r\n]+") do
      if line:sub(1, 1) == "/" then
        cache[name] = line
        return line
      end
    end
  end
  cache[name] = name
  return name
end

local function bin() return find("rexpass", M.bin) end
local function rexbin() return find("rex", M.rex) end

-- Environment for the `rexpass` child: PATH with the folders of rexpass and rex in front.
local function child_env()
  local dirs, seen = {}, {}
  local function add(d)
    if d and d ~= "" and not seen[d] then
      seen[d] = true
      dirs[#dirs + 1] = d
    end
  end
  for _, p in ipairs({ bin(), rexbin() }) do add(p:match("^(.*)/[^/]+$")) end
  add(os.getenv("PATH"))
  return { PATH = table.concat(dirs, ":") }
end

-- Pseudo-entries shown in the picker when there is something to tell the user.
local UNLOCK = "__rexpass_unlock"
local NOTHING = "__rexpass_nothing"

-- Run `rexpass --agent-only <args...>`; --agent-only guarantees it never waits on a prompt.
local function rexpass(args, stdin)
  local argv = { bin(), "--agent-only" }
  for _, a in ipairs(args) do argv[#argv + 1] = a end
  return rex.exec(argv, { timeout = 10, stdin = stdin, env = child_env() })
end

-- A config action has no output of its own, so failures are shown in a prompt row (and logged).
-- Prompts only work inside an action's run function and functions it calls directly.
local function show_problem(title, detail, command)
  rex.log("error", "rexpass: " .. title .. ": " .. tostring(detail))
  rex.ui.pick({
    title = "rexpass",
    items = { { id = NOTHING, title = title, subtitle = detail, detail = command, icon = "gear" } },
  })
end

-- A short, single-string description of a failed rex.exec result (or of its `nil, err`).
local function describe_failure(r, err)
  if not r then return tostring(err) end
  local text = r.stderr or ""
  if text:match("^%s*$") then text = r.stdout or "" end
  text = text:gsub("^%s+", "")
  text = text:gsub("%s+$", "")
  if text == "" then text = "exit code " .. tostring(r.code) end
  return text:sub(1, 300)
end

-- `rex split` focuses the new pane, but the palette closing afterwards can hand focus back to the
-- old one. So focus the new block again a moment later, from a detached background command
-- (`rex block focus`), which outlives this action. Best effort: failures are only logged.
local function focus_later(ctx, json_text)
  local ok, info = pcall(rex.json.decode, json_text or "")
  local id = ok and type(info) == "table" and type(info.block_ids) == "table" and info.block_ids[1]
  if not id then
    rex.log("error", "rexpass: could not read the new pane's id, so it is not focused again")
    return
  end
  local argv = { "/bin/sh", "-c", 'sleep "$1"; shift; exec "$@"', "sh", tostring(M.focus_delay),
                 rexbin(), "block", "focus" }
  if ctx.session_id then
    argv[#argv + 1] = "-s"
    argv[#argv + 1] = ctx.session_id
  end
  argv[#argv + 1] = id
  local started, err = pcall(function() return rex.exec.start(argv, { detach = true, env = child_env() }) end)
  if not started then rex.log("error", "rexpass: could not focus the unlock pane: " .. tostring(err)) end
end

-- Open an unlock pane next to the current one. The pane runs `rexpass unlock`, where the
-- master password is typed with a normal masked prompt, and closes when it finishes.
local function open_unlock_pane(ctx)
  local argv = { rexbin(), "split" }
  if ctx.session_id then
    argv[#argv + 1] = "-s"
    argv[#argv + 1] = ctx.session_id
  end
  for _, a in ipairs({ "--json", "--split=below", "--ratio", "25", "--label", "rexpass-unlock", "--", bin(), "unlock", "--hold" }) do
    argv[#argv + 1] = a
  end
  local r, err = rex.exec(argv, { timeout = 10, env = child_env() })
  if r and r.ok then
    focus_later(ctx, r.stdout)
    return true
  end
  return false, describe_failure(r, err), table.concat(argv, " ")
end

local function unlock_with_feedback(ctx)
  local ok, detail, command = open_unlock_pane(ctx)
  if not ok then show_problem("Could not open the unlock pane", detail, command) end
end

-- Show the entries and return the chosen entry name (or nil).
-- Must be called directly from an action's run function: rex.ui.* does not work
-- from key functions, handlers, pcall or rex.invoke.
local function choose(ctx, title)
  local r, err = rexpass({ "ls", "--json" })
  local items

  if not r then
    items = { { id = NOTHING, title = "Cannot run rexpass", subtitle = tostring(err) .. " (tried: " .. bin() .. ")", icon = "gear" } }
  elseif r.code == 3 then
    items = { { id = UNLOCK, title = "Vault is locked: unlock…", subtitle = "Opens a pane for the master password", icon = "gear" } }
  elseif not r.ok then
    items = { { id = NOTHING, title = "rexpass failed", subtitle = (r.stderr or ""):gsub("%s+$", ""), icon = "gear" } }
  else
    local list = rex.json.decode(r.stdout) or {}
    items = {}
    for _, e in ipairs(list) do
      items[#items + 1] = {
        id = e.name,
        title = e.name,
        subtitle = e.username ~= "" and e.username or nil,
        detail = e.url ~= "" and e.url or nil,
        icon = "person",
      }
    end
    if #items == 0 then
      items = { { id = NOTHING, title = "The vault is empty", subtitle = "Add entries with: rexpass add NAME", icon = "gear" } }
    end
  end

  local id = rex.ui.pick({ title = title, placeholder = "Search entries…", items = items })
  if id == UNLOCK then
    unlock_with_feedback(ctx)
    return nil
  end
  if id == NOTHING then return nil end
  return id
end

local function type_entry(ctx, name, flags)
  local argv = { "type", name }
  if ctx.block_id then
    argv[#argv + 1] = "-b"
    argv[#argv + 1] = ctx.block_id
  end
  for _, f in ipairs(flags) do argv[#argv + 1] = f end
  local r, err = rexpass(argv)
  if not r or not r.ok then
    show_problem("Could not type the password", describe_failure(r, err), bin() .. " " .. table.concat(argv, " "))
  end
end

local function define(name, title, description, flags)
  rex.action({
    name = name,
    title = title,
    category = "rexpass",
    description = description,
    keywords = "password secret login credentials",
    run = function(ctx, args)
      local entry = choose(ctx, title)
      if entry then type_entry(ctx, entry, flags) end
    end,
  })
end

define("rexpass_type", "rexpass: type password",
  "Pick an entry and type its password into the focused pane (no Enter).", {})
define("rexpass_type_enter", "rexpass: type password + Enter",
  "Pick an entry, type its password into the focused pane and press Enter.", { "--enter" })
define("rexpass_login", "rexpass: type username, Tab, password, Enter",
  "Pick an entry and fill a login form in the focused pane.", { "--user", "--tab", "--enter" })

rex.action({
  name = "rexpass_unlock",
  title = "rexpass: unlock",
  category = "rexpass",
  description = "Open a pane to unlock the vault (master password is asked in the pane).",
  run = function(ctx, args) unlock_with_feedback(ctx) end,
})

rex.action({
  name = "rexpass_lock",
  title = "rexpass: lock",
  category = "rexpass",
  description = "Forget the master password now.",
  run = function(ctx, args)
    local r, err = rexpass({ "lock" })
    if not r or not r.ok then
      show_problem("Could not lock the vault", describe_failure(r, err), bin() .. " lock")
    end
  end,
})

return M
