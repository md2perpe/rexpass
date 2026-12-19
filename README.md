# rexpass

Krypterad lösenordshanterare för terminalen. Python 3.11+. Installeras som kommandot `rexpass` och fungerar i vilken
terminal som helst. För [Rex](https://www.superlogical.com/rex) finns pluginen
[rex-password](https://github.com/md2perpe/rex-password), som skriver in lösenord från kommandopaletten.

## Kom igång

1. Installera rexpass (Python 3.11+), se [Installation](#installation):
   ```bash
   pipx install git+https://github.com/md2perpe/rexpass.git
   ```
2. Skapa ett valv. Du får ange ett huvudlösenord, två gånger. Det går inte att återställa om du glömmer det.
   ```bash
   rexpass init
   ```
3. Lägg till din första post och lås upp:
   ```bash
   rexpass add NAMN
   rexpass unlock
   rexpass get NAMN
   ```
4. Vill du använda det från Rex kommandopalett, installera pluginen
   [rex-password](https://github.com/md2perpe/rex-password) (se [Rex-plugin](#rex-plugin)).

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

## Backends: var lösenorden ligger

Som standard sparar rexpass allt i sin egen krypterade valvfil. Du kan i stället använda ett befintligt lager:

| backend | lagrar i | låsning |
|---|---|---|
| `file` (standard) | rexpass egen krypterade fil | huvudlösenord + rexpass agent (`rexpass unlock`) |
| `pass` | [pass](https://www.passwordstore.org/) (GPG-filer i `~/.password-store`) | gpg-agent |
| `keychain` | macOS nyckelring, via `security` | macOS |

Välj med `rexpass backend pass` (sparas i `~/.config/rexpass/config.toml`), med miljövariabeln `REXPASS_BACKEND`
eller med flaggan `--backend` (flagga går före miljövariabel, som går före konfigfil). `rexpass backend` visar vad som gäller.
Rex-pluginen kör bara kommandot `rexpass`, så den följer samma val utan att du ställer in något i Rex.

Alla kommandon (`add`, `get`, `ls`, `show`, `rm`, `type` och Rex-pluginen) fungerar likadant oavsett backend.
Det som skiljer:

- **pass:** inget huvudlösenord och inget `init` (du har redan ett `pass init`). `rexpass unlock` frågar efter
  GPG-lösenordet och lämnar det till gpg-agent (lämna tomt för att i stället få pinentry). `rexpass lock` rensar gpg-agents
  cache (`gpgconf --reload gpg-agent`). Är det låst får Rex-pluginen exit 3 och visar "Vault is locked: unlock…", precis som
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
det använder agenten eller avslutar med kod 3 (används av Rex-pluginen).

- Socket: `/tmp/rexpass-<uid>/agent.sock` (läge 0600 i en katalog med 0700), byt med `REXPASS_SOCK`.
- Varje anslutning kontrolleras mot ditt uid (SO_PEERCRED på Linux). `ls` returnerar aldrig lösenord.
- Agenten stänger av core dumps och ptrace (Linux) men håller nyckeln i processminnet, så den som är root på maskinen kan läsa den.
- Unix-sockets och `fork` krävs: Linux och macOS, inte Windows.

## Rex-plugin

Kommandopalett-delen (välj en post och skriv in den i panen, lås upp, lägg till, lås) ligger i ett eget repo:
[rex-password](https://github.com/md2perpe/rex-password). Den är bara ett gränssnitt mot kommandot `rexpass`
och behöver `rexpass` 0.1.0 eller nyare. Det är de här delarna av kommandoraden den använder:

- `ls --json` och `get NAMN --json` (poster som JSON; `ls` returnerar aldrig lösenord)
- `--agent-only` (fråga aldrig efter lösenord, avsluta med kod 3 om valvet är låst)
- `unlock --hold` och `add --hold` (för paner som stängs när kommandot avslutas)
- `lock`, `status`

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
pip install -e .
python -m unittest discover -s tests -v
```

## Licens

[MIT](LICENSE)
