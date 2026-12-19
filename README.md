# rexpass

Krypterad lösenordshanterare för terminalen, gjord för [Rex](https://www.superlogical.com/rex).
Python 3.11+. Installeras som kommandot `rexpass`.

## Kom igång

1. Installera [Rex](https://www.superlogical.com/rex).
2. Installera rexpass (Python 3.11+), se [Installation](#installation):
   ```bash
   pipx install git+https://github.com/md2perpe/rexpass.git
   ```
3. Skapa ett valv. Du får ange ett huvudlösenord, två gånger. Det går inte att återställa om du glömmer det.
   ```bash
   rexpass init
   ```
4. Kopiera Lua-filen till Rex konfigurationsmapp (`~/.config/rex`):
   ```bash
   rexpass lua --install
   ```
5. Läs in den i `~/.config/rex/init.lua`. Tangentbindningarna är valfria, alla actions finns i paletten ändå:
   ```lua
   require("rexpass")
   rex.bind("cmd+shift+p", "rexpass_type")    -- välj tangenter själv
   rex.bind("cmd+shift+l", "rexpass_login")
   ```
   Kör sedan `rex config check && rex config reload`.
6. Lägg till din första post och lås upp. I kommandopaletten: `rexpass: add entry`, sedan `rexpass: type password`
   (är valvet låst visas "Vault is locked: unlock…"). Eller i ett skal: `rexpass add NAMN`, `rexpass unlock`.

Hittar Rex inte `rexpass` (vanligt med pyenv), ange sökvägen i `init.lua` före `require`-raden används:
`require("rexpass").bin = "/full/sökväg/till/rexpass"`. Mer om varje del finns i avsnitten nedan.

## Installation

```bash
pipx install git+https://github.com/md2perpe/rexpass.git      # rekommenderas
uv tool install git+https://github.com/md2perpe/rexpass.git   # samma sak med uv
# eller, från en utcheckad kopia (helst i en virtuell miljö):
pip install .
```

`pipx` och `uv tool` lägger programmet i en egen isolerad miljö men gör kommandot `rexpass` tillgängligt för
din användare (i `~/.local/bin`), så det är en installation på användarnivå som inte rör dina andra
Python-paket. Se till att `~/.local/bin` finns i din `PATH` (`pipx ensurepath` fixar det). Vanlig `pip install`
rekommenderas inte globalt: moderna Python-installationer vägrar (PEP 668), och med pyenv hamnar kommandot som
en shim som är knuten till en Python-version.

Paketet ligger inte på PyPI. `cryptography` installeras automatiskt. Kontrollera med `rexpass --version`.
Rex-servern har ofta bara en minimal `PATH` (på macOS `/usr/bin:/bin:/usr/sbin:/sbin`), så `rexpass.lua`
letar själv efter `rexpass`: först inställningen nedan, sedan `~/.local/bin`, `~/bin`, `/opt/homebrew/bin`
och `/usr/local/bin`, sedan ditt inloggningsskal (`$SHELL -lic 'command -v rexpass'`).
Vill du ange sökvägen uttryckligen, i `init.lua`:

```lua
require("rexpass").bin = "/Users/du/.local/bin/rexpass"
```

(eller miljövariabeln `REXPASS_BIN` i Rex-serverns miljö). Sökvägen till `rex` behövs inte: Lua-filen
använder Rex Lua-API:t.

## Som Rex-plugin (rexpkg / manuell klon)

Repot har en `init.lua` i roten, så det kan användas som en vanlig Rex-plugin. Själva lösenordshanteraren är
fortfarande kommandot `rexpass` (se [Installation](#installation)), plugin-filen är bara Rex-sidan. Installera
alltså `rexpass` först (`pipx install …`), sedan pluginen:

```bash
git clone https://github.com/md2perpe/rexpass.git ~/.config/rex/plugins/rexpass
```

```lua
-- ~/.config/rex/init.lua
require("plugins.rexpass")                       -- fungerar utan argument
-- eller med inställningar (alla valfria, standardvärden inom parentes):
require("plugins.rexpass").setup{
  bin     = "/full/sökväg/till/rexpass",         -- (söker själv, se Installation)
  creator = "com.superlogical.terminal",         -- vem som tar emot tangenttryck
  flavor  = "com.superlogical.terminal.shell",   -- slags block för upplåsnings-/add-panen
  methods = { "write", "input" },                -- metoder som provas i ordning
  split   = { direction = "vertical", side = "after", ratio = 0.75 },
}
```

Pluginen binder aldrig några tangenter själv; actions (`rexpass_type`, `rexpass_type_enter`, `rexpass_login`,
`rexpass_unlock`, `rexpass_add`, `rexpass_lock`) finns i paletten, och du binder dem själv med `rex.bind`.
Den kör bara kommandot `rexpass` (via `rex.exec` och i en ny pane) och läser inga filer på egen hand.
`init.lua` i roten är en kopia av `src/rexpass/data/rexpass.lua`; ett test ser till att de är identiska.

## Backends: var lösenorden ligger

Som standard sparar rexpass allt i sin egen krypterade valvfil. Du kan i stället använda ett befintligt lager:

| backend | lagrar i | låsning |
|---|---|---|
| `file` (standard) | rexpass egen krypterade fil | huvudlösenord + rexpass agent (`rexpass unlock`) |
| `pass` | [pass](https://www.passwordstore.org/) (GPG-filer i `~/.password-store`) | gpg-agent |
| `keychain` | macOS nyckelring, via `security` | macOS |

Välj med `rexpass backend pass` (sparas i `~/.config/rexpass/config.toml`), med miljövariabeln `REXPASS_BACKEND`
eller med flaggan `--backend` (flagga går före miljövariabel, som går före konfigfil). `rexpass backend` visar vad som gäller.
Rex-skriptet läser konfigfilen, så du behöver inte ställa in något i Rex-serverns miljö.

Alla kommandon (`add`, `get`, `ls`, `show`, `rm`, `type` och paletten i Rex) fungerar likadant oavsett backend.
Det som skiljer:

- **pass:** inget huvudlösenord och inget `init` (du har redan ett `pass init`). `rexpass unlock` frågar efter
  GPG-lösenordet och lämnar det till gpg-agent (lämna tomt för att i stället få pinentry). `rexpass lock` rensar gpg-agents
  cache (`gpgconf --reload gpg-agent`). Är det låst får Rex-skriptet exit 3 och visar "Vault is locked: unlock…", precis som
  med filvalvet. Posternas namn är sökvägar (`web/github`). Filformatet är det vanliga: första raden är lösenordet, sedan
  `username: …` och `url: …`, resten är anteckningar. Listan i paletten visar bara namn (användarnamn och URL ligger i de
  krypterade filerna, och att dekryptera alla för listan vore långsamt). `pass` och `gpg` måste finnas i `PATH`.
- **keychain:** en post per nyckelringsobjekt (tjänst `rexpass:NAMN`, konto `rexpass`; användarnamn, URL och anteckningar
  som JSON i kommentarsfältet). Bara objekt vars tjänst börjar med `rexpass:` listas eller ändras. Annan nyckelring med
  `REXPASS_KEYCHAIN=/sökväg/till/x.keychain-db`. **Skrivet efter dokumentationen och provat mot en attrapp av `security`, inte
  på en riktig Mac.** `security add-generic-password` tar lösenordet som argument, så det syns kort för andra processer hos
  samma användare (`ps`) när du lägger till eller ändrar en post. Att läsa påverkas inte.
- `init` och `passwd` gäller bara filvalvet. Befintliga poster flyttas inte automatiskt mellan backends.

## Användning

```bash
rexpass init                       # skapa valv (~/.local/share/rexpass/vault.json)
rexpass add github -u me -g        # lägg till, generera lösenord
rexpass add bank --url https://... # lägg till, skriv in lösenordet
rexpass ls [sökord]
rexpass get github                 # kopiera till urklipp (rensas efter 20 s)
rexpass get github --show          # skriv ut
rexpass get github --field username
rexpass gen -l 32
rexpass rm github
rexpass passwd                     # byt huvudlösenord
```

Namn matchas även som delsträng (`get hub` hittar `github` om det är unikt).
Valvets plats kan ändras med `--vault` eller `REXPASS_VAULT`.

## Rex-integration

`type` skriver in uppgifter i en annan Rex-pane med `rex send`. Lösenordet skickas via
stdin, så det syns aldrig i processlistan.

```bash
rexpass type server1 -b ssh --user --tab --enter
```

Kör det i en egen pane och peka ut målpanen med `-b` (id eller `--label` från `rex run`/`rex split`).

## Agent (lås upp en gång)

```bash
rexpass unlock            # frågar efter huvudlösenordet (maskerat) och går sedan i bakgrunden
rexpass status            # unlocked (auto-lock in 14 min)
rexpass lock              # glöm nyckeln direkt
```

Medan agenten körs fråger `get`, `ls`, `show` och `type` den i stället för att be om huvudlösenordet.
Den låser sig själv efter 15 minuters inaktivitet (`-t MIN`, `0` = aldrig), läser om valvet när filen ändras
och låser sig om huvudlösenordet byts. `--agent-only` gör att ett kommando aldrig frågar efter lösenord:
det använder agenten eller avslutar med kod 3 (används av Lua-genvägen).

- Socket: `/tmp/rexpass-<uid>/agent.sock` (läge 0600 i en katalog med 0700), byt med `REXPASS_SOCK`.
- Varje anslutning kontrolleras mot ditt uid (SO_PEERCRED på Linux). `ls` returnerar aldrig lösenord.
- Agenten stänger av core dumps och ptrace (Linux) men håller nyckeln i processminnet, så den som är root på maskinen kan läsa den.
- Unix-sockets och `fork` krävs: Linux och macOS, inte Windows.

## Genväg i Rex (palett)

```bash
rexpass lua --install     # kopierar rexpass.lua till Rex konfigurationsmapp (~/.config/rex)
rexpass lua               # skriver bara ut var filen ligger i det installerade paketet
```

Är Rex konfigurationsmapp en annan (`REX_CONFIG`) anger du den med `--to MAPP`.

I `~/.config/rex/init.lua`:

```lua
require("rexpass")
rex.bind("cmd+shift+p", "rexpass_type")   -- välj tangenter själv
rex.bind("cmd+shift+l", "rexpass_login")
```

Därefter `rex config check` och `rex config reload`. Följande actions dyker upp i kommandopaletten:
`rexpass: type password`, `type password + Enter`, `type username, Tab, password, Enter`, `add entry`, `unlock` och `lock`.
Listan visar bara namn, användarnamn och URL. `rexpass: lock` bekräftar med en rad ("The vault is locked") i paletten; Rex har inget meddelande-API för config-actions, så Enter eller Esc stänger raden. Är valvet låst visar listan "Vault is locked: unlock…" som
öppnar en pane för huvudlösenordet.

`rexpass: add entry` registrerar ett nytt lösenord: namn och användarnamn (valfritt) anges i paletten (`rex.ui.input`),
sedan väljer du att generera lösenordet eller skriva det själv (då frågas det två gånger, och olika svar sparar ingenting). Själva lösenordet och huvudlösenordet frågas
alltid (maskerat) i en ny pane som kör `rexpass add --hold`, aldrig i paletten. Panen väntar på Enter så att
resultatet hinner läsas. Finns namnet redan får du ett felmeddelande; skriv över med `rexpass add -f` i skalet. URL och anteckningar sätts med `rexpass add --url … --notes …` i skalet.
Fältnamnen i `rex.ui.input` (`title`, `placeholder`) är gissade efter `rex.ui.pick`, så säg till om Rex klagar.

Allt görs med Rex Lua-API:t, inte med kommandot `rex`: unlock-panen öppnas med `rex.session.new_split`
(med `focus = true`, blocktypen `com.superlogical.terminal.shell`) och inmatningen sker med `rex.block.call("com.superlogical.terminal", "write", …)` (och, om servern saknar `write`, `"input"`; ordningen ändras med `require("rexpass").methods = { "input", "write" }`). Saknas båda visar paletten vilka metoder som provats; `rex block inspect --json` visar vad din Rex-server erbjuder.

**Avvägning:** när du väljer en post hämtar Lua användarnamn och lösenord från agenten
(`rexpass get --json`) och skriver in dem. Lösenordet passerar alltså genom Lua-processen här, till skillnad
från `rexpass type` (som pipar det direkt till `rex send`). Det loggas, visas eller sparas inte, och sparas
inte längre än anropet; felmeddelanden rensas från det.

Standard är en pane under den nuvarande (`vertical`, `after`, gamla panen behåller 75 %). Var unlock-panen hamnar ställer du in i `init.lua`; riktningen och förhållandet är inte närmare dokumenterade
i Rex, så pröva dig fram om den hamnar fel:

```lua
require("rexpass").split = { direction = "horizontal", side = "after", ratio = 0.6 }
```

Fokus: unlock-panen öppnas med `focus = true`, och som sista steg i actionen anropas dessutom
`rex.session.focus_block` på den nya panen. Rex dokumenterar inte vad paletten gör med fokus när den stängs,
och config-actions har inga timers, så det går inte att fokusera "efter" paletten. Om panen ändå inte får
fokus: bind en egen tangent till unlock-actionen, så öppnas ingen palett alls:

```lua
rex.bind("cmd+shift+u", "rexpass_unlock")
```

Lua-filen är skriven mot den publika dokumentationen. Den är körd i Lua 5.1 mot en mock av Rex-API:t
(`tests/test_lua.py`, kräver `lupa`), men **inte provad i en riktig Rex**.

## Säkerhet

- AES-256-GCM, nyckel via scrypt (N=2^15, r=8, p=1), nytt salt och ny nonce vid varje sparning.
- Headern (inkl. KDF-parametrar) är autentiserad; ändringar upptäcks.
- Entrynamn, användarnamn och URL:er krypteras också, inte bara lösenorden.
- Valvfilen skrivs atomiskt med läge 0600 (katalogen 0700).
- Urklipp: `pbcopy`/`wl-copy`/`xclip`/`xsel`, annars OSC 52 (fungerar över SSH om terminalen tillåter det).
- Ingen återställning om huvudlösenordet glöms bort.

## Tester

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"          # "test" lägger till lupa för Lua-testerna
python -m unittest discover -s tests -v
```
