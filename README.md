# rexpass

Krypterad lösenordshanterare för terminalen, gjord för [Rex](https://www.superlogical.com/rex).
Python 3.11+. Installeras som kommandot `rexpass`.

## Installation

```bash
pipx install git+ssh://git@github.com/md2perpe/rexpass.git   # rekommenderas: isolerad miljö
# eller, från en utcheckad kopia:
pip install .
```

Paketet ligger inte på PyPI. `cryptography` installeras automatiskt. Kontrollera med `rexpass --version`.
Rex-servern har ofta bara en minimal `PATH` (på macOS `/usr/bin:/bin:/usr/sbin:/sbin`), så `rexpass.lua`
letar själv efter `rexpass` och `rex`: först inställningarna nedan, sedan `~/.local/bin`, `~/bin`,
`/opt/homebrew/bin` och `/usr/local/bin`, sedan ditt inloggningsskal (`$SHELL -lic 'command -v …'`).
Vill du ange sökvägarna uttryckligen, i `init.lua`:

```lua
local rp = require("rexpass")
rp.bin = "/Users/du/.local/bin/rexpass"
rp.rex = "/usr/local/bin/rex"      -- sökvägen som `command -v rex` ger i ditt skal
```

(eller miljövariablerna `REXPASS_BIN` och `REXPASS_REX` i Rex-serverns miljö). Mapparna läggs också först i
`PATH` för `rexpass`-processen, så att `rexpass type` hittar `rex send`.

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
`rexpass: type password`, `type password + Enter`, `type username, Tab, password, Enter`, `unlock` och `lock`.
Listan visar bara namn, användarnamn och URL. Lösenordet skrivs av `rexpass type` via `rex send`, så det går
aldrig genom Lua. Är valvet låst visar listan "Vault is locked: unlock…" som öppnar en pane för huvudlösenordet.

Unlock-panen som öppnas när valvet är låst får fokus. `rex split` fokuserar den nya panen, men när paletten
stängs kan fokus gå tillbaka, så Lua-koden fokuserar den igen en kort stund senare (`rex block focus`, 0,4 s).
Ändra fördröjningen med `require("rexpass").focus_delay = 0.8` (sekunder) om fokus ändå hamnar fel.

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
