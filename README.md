# rexpass

Krypterad lösenordshanterare för terminalen, gjord för [Rex](https://www.superlogical.com/rex).
En enda Python-fil. Beroende: `pip install cryptography`.

```bash
./rexpass.py init                       # skapa valv (~/.local/share/rexpass/vault.json)
./rexpass.py add github -u me -g        # lägg till, generera lösenord
./rexpass.py add bank --url https://... # lägg till, skriv in lösenordet
./rexpass.py ls [sökord]
./rexpass.py get github                 # kopiera till urklipp (rensas efter 20 s)
./rexpass.py get github --show          # skriv ut
./rexpass.py get github --field username
./rexpass.py gen -l 32
./rexpass.py rm github
./rexpass.py passwd                     # byt huvudlösenord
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
mkdir -p ~/.config/rex && cp rex/rexpass.lua ~/.config/rex/
```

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

Lua-filen är skriven mot den publika dokumentationen. Den är körd i Lua 5.1 mot en mock av Rex-API:t
(`test_lua.py`, kräver `pip install lupa`), men **inte provad i en riktig Rex**.

## Säkerhet

- AES-256-GCM, nyckel via scrypt (N=2^15, r=8, p=1), nytt salt och ny nonce vid varje sparning.
- Headern (inkl. KDF-parametrar) är autentiserad; ändringar upptäcks.
- Entrynamn, användarnamn och URL:er krypteras också, inte bara lösenorden.
- Valvfilen skrivs atomiskt med läge 0600 (katalogen 0700).
- Urklipp: `pbcopy`/`wl-copy`/`xclip`/`xsel`, annars OSC 52 (fungerar över SSH om terminalen tillåter det).
- Ingen återställning om huvudlösenordet glöms bort.

## Tester

```bash
python3 -m unittest -v
```
