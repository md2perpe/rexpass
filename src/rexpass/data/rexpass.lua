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
-- Needs `rexpass` on PATH for the Rex server (or set REXPASS_BIN to its full path).
-- Unlock the vault once with `rexpass unlock`, or just run the "rexpass: unlock" action.
--
-- Secrets never pass through Lua: the picker only sees entry names, usernames and
-- URLs. The chosen password is typed by `rexpass type`, which pipes it to `rex send`.
--
-- NOTE: written against the public Rex docs (rex.action, rex.ui.pick, rex.exec, ...).
-- It runs in Lua 5.1 against a mock of that API (see test_lua.py), but has not been
-- tried in a real Rex. Check it with `rex config check` before relying on it.

local BIN = os.getenv("REXPASS_BIN") or "rexpass"

-- Pseudo-entries shown in the picker when there is something to tell the user.
local UNLOCK = "__rexpass_unlock"
local NOTHING = "__rexpass_nothing"

-- Run `rexpass --agent-only <args...>`; --agent-only guarantees it never waits on a prompt.
local function rexpass(args, stdin)
  local argv = { BIN, "--agent-only" }
  for _, a in ipairs(args) do argv[#argv + 1] = a end
  return rex.exec(argv, { timeout = 10, stdin = stdin })
end

-- Open an unlock pane next to the current one. The pane runs `rexpass unlock`, where the
-- master password is typed with a normal masked prompt, and closes when it finishes.
local function open_unlock_pane(ctx)
  local argv = { "rex", "split" }
  if ctx.session_id then
    argv[#argv + 1] = "-s"
    argv[#argv + 1] = ctx.session_id
  end
  for _, a in ipairs({ "--split=below", "--ratio", "25", "--label", "rexpass-unlock", "--", BIN, "unlock" }) do
    argv[#argv + 1] = a
  end
  local r, err = rex.exec(argv, { timeout = 10 })
  if not r or not r.ok then
    rex.log("error", "rexpass: could not open unlock pane: " .. tostring(err or (r and r.stderr)))
  end
end

-- Show the entries and return the chosen entry name (or nil).
-- Must be called directly from an action's run function: rex.ui.* does not work
-- from key functions, handlers, pcall or rex.invoke.
local function choose(ctx, title)
  local r, err = rexpass({ "ls", "--json" })
  local items

  if not r then
    items = { { id = NOTHING, title = "Cannot run rexpass", subtitle = tostring(err), icon = "gear" } }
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
    open_unlock_pane(ctx)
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
    rex.log("error", "rexpass type failed: " .. tostring(err or (r and r.stderr)))
  end
end

local function define(name, title, description, flags)
  rex.action({
    name = name,
    title = title,
    category = "rexpass",
    description = description,
    keywords = { "password", "secret", "login", "credentials" },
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
  run = function(ctx, args) open_unlock_pane(ctx) end,
})

rex.action({
  name = "rexpass_lock",
  title = "rexpass: lock",
  category = "rexpass",
  description = "Forget the master password now.",
  run = function(ctx, args)
    local r, err = rexpass({ "lock" })
    if not r or not r.ok then
      rex.log("error", "rexpass lock failed: " .. tostring(err or (r and r.stderr)))
    end
  end,
})
