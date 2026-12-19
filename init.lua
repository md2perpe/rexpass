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
-- Everything is done with the Rex Lua API (rex.session.new_split, rex.block.call, ...),
-- so the `rex` command is not needed. Only `rexpass` itself has to be found. A Rex server
-- started from the desktop has a minimal PATH (/usr/bin:/bin:/usr/sbin:/sbin), so it is
-- looked up in this order:
--   1. require("rexpass").bin, or the REXPASS_BIN environment variable
--   2. ~/.local/bin, ~/bin, /opt/homebrew/bin, /usr/local/bin
--   3. your login shell (`$SHELL -lic 'command -v rexpass'`)
--   4. the bare name, resolved through PATH
-- To pin it explicitly, in init.lua (before the actions are used):
--       require("rexpass").bin = "/Users/me/.local/bin/rexpass"
-- Unlock the vault once with `rexpass unlock`, or just run the "rexpass: unlock" action.
--
-- Where the unlock pane opens can be tuned the same way:
--       require("rexpass").split = { direction = "horizontal", side = "after", ratio = 0.6 }
--
-- Secrets: the picker only sees entry names, usernames and URLs. When you choose an entry,
-- this script fetches the username and password from the agent (`rexpass get --json`) and
-- types them into the pane with rex.block.call(..., "write", ...). So, unlike
-- `rexpass type` (which pipes the password straight to `rex send`), the password does pass
-- through Lua here. It is never logged, shown, or kept longer than the call.
--
-- NOTE: written against the public Rex docs (rex.action, rex.ui.pick, rex.exec,
-- rex.session.new_split, rex.block.call). It runs in Lua 5.1 against a mock of that API
-- (see tests/test_lua.py), but has not been tried in a real Rex. Check it with
-- `rex config check` before relying on it.

local M = {}
M.bin = os.getenv("REXPASS_BIN")
-- The block creator that owns terminal blocks (first argument of rex.block.call, for typing).
M.creator = "com.superlogical.terminal"
-- Block methods used to type, tried in this order while the server says "method not found".
M.methods = { "write", "input" }
-- The flavor of block to create for the unlock pane (rex.layout.block{ flavor = ... }).
M.flavor = "com.superlogical.terminal.shell"
-- How the unlock pane is split off the current one (see rex.session.new_split): "vertical" stacks
-- it below ("horizontal" would put it beside), and `ratio` is the share kept by the old pane.
M.split = { direction = "vertical", side = "after", ratio = 0.75 }

-- Options in one call, for plugin managers that load this file with
--   require("plugins.rexpass").setup{ bin = "...", split = { ratio = 0.6 } }
-- Every option is optional; calling it with nothing changes nothing. The actions themselves are
-- registered when the file is loaded, and no key is bound: do that in your own init.lua.
--   bin      path of the `rexpass` command          (default: found automatically, see above)
--   creator  block creator used for typing           (default "com.superlogical.terminal")
--   flavor   block flavor of the unlock/add pane     (default "com.superlogical.terminal.shell")
--   methods  typing methods to try, in order         (default { "write", "input" })
--   split    { direction, side, ratio } of the pane  (default vertical / after / 0.75)
function M.setup(opts)
  opts = opts or {}
  for _, k in ipairs({ "bin", "creator", "flavor", "methods" }) do
    if opts[k] ~= nil then M[k] = opts[k] end
  end
  if type(opts.split) == "table" then
    M.split = M.split or {}
    for k, v in pairs(opts.split) do M.split[k] = v end
  end
  return M
end

local function file_exists(path)
  if not (io and io.open) then return false end
  local f = io.open(path, "r")
  if f then f:close() return true end
  return false
end

local cache = {}

-- Full path of `rexpass`: configured value, well-known folders, login shell, else the bare name.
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

-- Environment for the `rexpass` child: PATH with rexpass's own folder in front.
local function child_env()
  local path = os.getenv("PATH")
  local dir = bin():match("^(.*)/[^/]+$")
  if dir and dir ~= "" then path = dir .. (path and path ~= "" and (":" .. path) or "") end
  return path and { PATH = path } or nil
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
local function show_notice(title, detail, command)
  rex.ui.pick({
    title = "rexpass",
    items = { { id = NOTHING, title = title, subtitle = detail, detail = command, icon = "gear" } },
  })
end

local function show_problem(title, detail, command)
  rex.log("error", "rexpass: " .. title .. ": " .. tostring(detail))
  show_notice(title, detail, command)
end

-- Remove every occurrence of `secret` from `text` (plain-text match, no patterns).
local function scrub(text, secret)
  text = tostring(text)
  if not secret or secret == "" then return text end
  local out, from = {}, 1
  while true do
    local a, b = text:find(secret, from, true)
    if not a then break end
    out[#out + 1] = text:sub(from, a - 1)
    out[#out + 1] = "***"
    from = b + 1
  end
  out[#out + 1] = text:sub(from)
  return table.concat(out)
end

-- A short, single-string description of a failed rex.exec result (or of its `nil, err`).
-- With `stderr_only` the output is never used as a fallback (it may hold secrets).
local function describe_failure(r, err, stderr_only)
  if not r then return tostring(err) end
  local text = r.stderr or ""
  if text:match("^%s*$") and not stderr_only then text = r.stdout or "" end
  text = text:gsub("^%s+", "")
  text = text:gsub("%s+$", "")
  if text == "" then text = "exit code " .. tostring(r.code) end
  return text:sub(1, 300)
end

-- Open a pane next to the current one running `command` (a list), and focus it. Used for
-- everything that needs a masked prompt (master password, new entry password): those are typed
-- in the pane, never in the palette. The pane closes when the command finishes.
-- Returns true, or false and a description of what went wrong.
local function open_pane(ctx, command)
  local split = M.split or {}
  local spec = {
    direction = split.direction or "vertical",
    side = split.side or "after",
    ratio = split.ratio or 0.75,
    focus = true,
    layout = rex.layout.block({
      flavor = M.flavor,
      options = { command = command },
    }),
  }
  if ctx.session_id then spec.session_id = ctx.session_id end
  if ctx.block_id then spec.anchor_id = ctx.block_id end

  local ok, res, err = pcall(rex.session.new_split, spec)
  if not ok then return false, tostring(res) end
  if res == nil then return false, tostring(err or "rex.session.new_split failed") end

  -- `focus = true` above should already focus the new pane. Ask for it once more as the last step
  -- of the action, in case something that happens while the palette closes moved focus away.
  -- Best effort: failures are only logged.
  local ids = type(res) == "table" and res.block_ids or nil
  local id = type(ids) == "table" and ids[1] or nil
  if id then
    local fspec = { block_id = id }
    if ctx.session_id then fspec.session_id = ctx.session_id end
    local fok, fres, ferr = pcall(rex.session.focus_block, fspec)
    if not fok then
      rex.log("error", "rexpass: could not focus the new pane: " .. tostring(fres))
    elseif fres == nil and ferr ~= nil then
      rex.log("error", "rexpass: could not focus the new pane: " .. tostring(ferr))
    end
  else
    rex.log("error", "rexpass: could not read the new pane's id, so it is not focused again")
  end
  return true
end

local function unlock_with_feedback(ctx)
  local ok, detail = open_pane(ctx, { bin(), "unlock", "--hold" })
  if not ok then show_problem("Could not open the unlock pane", detail, "rex.session.new_split") end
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
    items = { { id = NOTHING, title = "rexpass failed", subtitle = describe_failure(r, err), icon = "gear" } }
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

-- What to type, in order: username, Tab, password, Enter (each only when asked for; an empty
-- username is skipped). Two ways to hand it to a terminal block, depending on what the Rex
-- server offers:
--   write  { data = "user\tpassword\r" }                  bytes, as if typed
--   input  { parts = { {text=…}, {key="tab"}, … } }        text and key presses
local function typing_call(method, cred, opts)
  local user = opts.user and type(cred.username) == "string" and cred.username ~= "" and cred.username or nil
  if method == "write" then
    return { data = (user or "") .. (opts.tab and "\t" or "") .. cred.password .. (opts.enter and "\r" or "") }
  end
  local parts = {}
  if user then parts[#parts + 1] = { text = user } end
  if opts.tab then parts[#parts + 1] = { key = "tab" } end
  parts[#parts + 1] = { text = cred.password }
  if opts.enter then parts[#parts + 1] = { key = "enter" } end
  return { parts = parts }
end

local function is_missing_method(msg)
  msg = tostring(msg):lower()
  return msg:find("method not found", 1, true) ~= nil or msg:find("method_not_found", 1, true) ~= nil
end

-- Type the credentials into the current pane with the first method that exists.
-- Returns true, or false and a message (with the password scrubbed out of it).
local function type_credentials(ctx, cred, opts, secret)
  local errors = {}
  for _, method in ipairs(M.methods) do
    local call = typing_call(method, cred, opts)
    if ctx.block_id then call.block_id = ctx.block_id end
    local ok, res, cerr = pcall(rex.block.call, M.creator, method, call)
    call = nil
    local msg
    if not ok then
      msg = scrub(res, secret)
    elseif res == nil and cerr ~= nil then
      msg = scrub(cerr, secret)
    else
      return true
    end
    errors[#errors + 1] = method .. ": " .. msg
    if not is_missing_method(msg) then break end  -- a real failure: do not type it a second time
  end
  return false, table.concat(errors, "; ")
end

-- Fetch the entry's credentials from the agent and type them into the current pane.
local function type_entry(ctx, name, opts)
  local shown = bin() .. " get " .. name .. " --json"
  local r, err = rexpass({ "get", name, "--json" })
  if not r or not r.ok then
    -- stderr only: stdout of a successful `get --json` is the password.
    show_problem("Could not get the password", describe_failure(r, err, true), shown)
    return
  end

  local okj, cred = pcall(rex.json.decode, r.stdout or "")
  r = nil
  local secret = okj and type(cred) == "table" and cred.password or nil
  if type(secret) ~= "string" or secret == "" then
    show_problem("Could not get the password", "unexpected reply from rexpass", shown)
    return
  end

  local ok, msg = type_credentials(ctx, cred, opts, secret)
  cred = nil
  if not ok then
    show_problem("Could not type the password", msg, "rex.block.call " .. M.creator .. " (see `rex block inspect --json`)")
  end
end

local function define(name, title, description, opts)
  rex.action({
    name = name,
    title = title,
    category = "rexpass",
    description = description,
    keywords = "password secret login credentials",
    run = function(ctx, args)
      local entry = choose(ctx, title)
      if entry then type_entry(ctx, entry, opts) end
    end,
  })
end

-- Ask for one line in the palette. Returns the trimmed text ("" if left empty), or nil if the
-- prompt was cancelled. Like rex.ui.pick this only works directly inside an action's run function.
local function ask(title, placeholder)
  local v, reason = rex.ui.input({ title = title, placeholder = placeholder })
  if v == nil then
    if reason ~= nil then return nil end
    return ""
  end
  return (tostring(v):gsub("^%s+", ""):gsub("%s+$", ""))
end

-- Add an entry: name and username are asked in the palette; the password is typed (masked) in a
-- pane running `rexpass add`, or generated. The master password is asked there too.
local GENERATE = "__rexpass_generate"
local TYPE_IT = "__rexpass_type_it"

local function add_entry(ctx)
  local title = "rexpass: add entry"
  local name = ask(title .. " (1/2): name", "e.g. github-work")
  if name == nil then return end
  if name == "" then
    show_problem("An entry needs a name", "Nothing was added.", nil)
    return
  end
  local user = ask(title .. " (2/2): username (optional)", "username or email")
  if user == nil then return end
  local how = rex.ui.pick({
    title = title,
    placeholder = "Password…",
    items = {
      { id = GENERATE, title = "Generate a random password", subtitle = "24 characters; fetch it later with the palette", icon = "gear" },
      { id = TYPE_IT, title = "Type the password myself", subtitle = "Asked (masked) in a new pane", icon = "gear" },
    },
  })
  if how ~= GENERATE and how ~= TYPE_IT then return end

  local command = { bin(), "add", "--hold" }
  if user ~= "" then command[#command + 1] = "-u"; command[#command + 1] = user end
  if how == GENERATE then command[#command + 1] = "-g" end
  command[#command + 1] = "--"  -- so that a name starting with "-" is still a name
  command[#command + 1] = name
  local ok, detail = open_pane(ctx, command)
  if not ok then show_problem("Could not open the add pane", detail, "rex.session.new_split") end
end

define("rexpass_type", "rexpass: type password",
  "Pick an entry and type its password into the focused pane (no Enter).", {})
define("rexpass_type_enter", "rexpass: type password + Enter",
  "Pick an entry, type its password into the focused pane and press Enter.", { enter = true })
define("rexpass_login", "rexpass: type username, Tab, password, Enter",
  "Pick an entry and fill a login form in the focused pane.", { user = true, tab = true, enter = true })

rex.action({
  name = "rexpass_unlock",
  title = "rexpass: unlock",
  category = "rexpass",
  description = "Open a pane to unlock the vault (master password is asked in the pane).",
  run = function(ctx, args) unlock_with_feedback(ctx) end,
})

rex.action({
  name = "rexpass_add",
  title = "rexpass: add entry",
  category = "rexpass",
  description = "Add a password: asks for name and username, then the password in a pane.",
  keywords = "password secret new register save create",
  run = function(ctx, args) add_entry(ctx) end,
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
    elseif (r.stdout or ""):match("^%s*Locked") then
      -- Rex has no toast API for config actions, so confirm in a one-row prompt (Enter or Esc closes it).
      show_notice("The vault is locked", "The master password is forgotten. Unlock with “rexpass: unlock”.")
    else
      show_notice("The vault was not unlocked", "Nothing to lock.")
    end
  end,
})

return M
