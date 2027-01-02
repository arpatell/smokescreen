# Smokescreen

[![CI](https://github.com/arpatell/smokescreen/actions/workflows/ci.yml/badge.svg)](https://github.com/arpatell/smokescreen/actions/workflows/ci.yml)
[![End-to-end (Windows)](https://github.com/arpatell/smokescreen/actions/workflows/e2e.yml/badge.svg)](https://github.com/arpatell/smokescreen/actions/workflows/e2e.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**API keys your AI agents can use, but never read.**

## Quickstart

You give smk a key once. Programs and agents only ever see its name, `smk:NAME`. When one sends that to the key's own site, smk swaps in the real key on the way out.

**1. Install**, then choose a passphrase in the window that opens.

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/arpatell/smokescreen/main/install.ps1 | iex
```

macOS / Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/arpatell/smokescreen/main/install.sh | sh
```

**2. Tell your AI agents about it**, once, in a new terminal:

```sh
smk agents
```

**3. Add a key.** Ask your agent to *"add Helius to smk"*. It sets up the name and site, then you paste the key where it isn't shown:

```sh
smk set HELIUS_API_KEY
```

Or do it all yourself: `smk HELIUS_API_KEY "your-key" "mainnet.helius-rpc.com"`

**4. Use it.** Run your programs as usual: they read `HELIUS_API_KEY` like any environment variable. In a config file or command, write `smk:HELIUS_API_KEY` where the key would go.

`smk list` shows your keys and their sites. `smk ui` opens the window, where you can see, change or delete a key with your passphrase.

![The Smokescreen window: key names, their sites and dates; values are never shown unless you reveal one with your passphrase](assets/screenshot.png)

## In more detail

`smk` is one small program for people who work alongside AI coding agents (Claude Code, Codex, Cursor and friends). You add a key once. From then on every program on your computer, and every agent, can *use* it by name. None of them ever sees the value.

**Let your agent do the setup, then paste the key yourself.** Tell your agent: *"set up a Smokescreen key for Helius"*. It finds the API's host in the docs and runs:

```text
$ smk HELIUS_API_KEY "mainnet.helius-rpc.com"
HELIUS_API_KEY will only be sent to mainnet.helius-rpc.com. Add its value, pasted where it isn't shown: smk set HELIUS_API_KEY
```

Then you paste the key in your own terminal. smk shows you the site the agent set up and asks first; what you paste isn't shown, so it never ends up in a command line, your shell's history or the scrollback. From then on the key is sent there and nowhere else:

```text
$ smk set HELIUS_API_KEY
Send HELIUS_API_KEY only to mainnet.helius-rpc.com? [y/N] y
Paste the value of HELIUS_API_KEY (not shown), then Enter:
Added HELIUS_API_KEY (sent only to mainnet.helius-rpc.com)
```

The agent never sees the key. Once it has a value, its site can only be changed in the Smokescreen window, with your passphrase. If the site looks wrong, answer `n` (nothing is saved) and give the right one: `smk HELIUS_API_KEY "your-key" "the-right-host"`.

Or all at once, and the rest:

```text
$ smk HELIUS_API_KEY "your-key" "mainnet.helius-rpc.com"   # a key and its site in one go
$ smk OPENAI_API_KEY "sk-..."     # well-known names need no site
$ smk list                        # names only
NAME            UPDATED     SITES
HELIUS_API_KEY  2026-12-17  mainnet.helius-rpc.com
OPENAI_API_KEY  2026-12-17  api.openai.com
$ echo $OPENAI_API_KEY            # what every program and agent sees
smk:OPENAI_API_KEY
$ python app.py                   # ...and the app still talks to OpenAI normally
```

## How it works

1. **The safe.** `smk` runs a small background process, *the safe*, which holds your keys. It locks itself so that no other program running as you can read its memory, inject code into it or debug it. You can still stop it at any time.
2. **Placeholders everywhere.** Every program gets an environment variable per key, but its value is a placeholder: `OPENAI_API_KEY=smk:OPENAI_API_KEY`. Agents can read the names and use them. The placeholders are worthless on their own.
3. **The swap happens on the way out.** Programs are pointed at the safe as their HTTPS proxy. When an HTTPS request to a key's own site (say `api.openai.com`) carries `smk:OPENAI_API_KEY` where a key belongs (an auth header, `?api_key=`, or a place you approved for that key), the safe puts the real key in its place and sends the request on. Every key has a site, so a server that isn't the key's site never gets it. The program never holds the real key, so it can't print it, log it, or send it anywhere else.
4. **You approve anything sensitive in the safe's own window.** Seeing or deleting a key, changing where it may be sent, and choosing your passphrase all happen only in the Smokescreen window. The window draws itself pixel by pixel, is hidden from screenshots and screen recording, and on Windows ignores keystrokes and clicks that software generates. The terminal never prints a value. It asks for your passphrase only when you run `smk unlock` yourself, to let programs use keys after a login (handy when you're connected over SSH), or `smk rotate NAME`, to replace a key's value there; it doesn't show what you type, and run by a program instead of typed in a terminal it only opens the window.

Nothing to change in your code: it keeps reading `process.env.OPENAI_API_KEY` or `os.environ["OPENAI_API_KEY"]`.

**Sites without a key** go through the safe too, because a program that uses `HTTPS_PROXY` sends all its HTTPS traffic there. The safe passes it on untouched: it doesn't decrypt it or read it, and it does so while locked as well (locked only holds back the keys). Two things follow:

- Those programs reach no site while the safe isn't running: in the seconds after you log in before it starts (it starts from a task at login), or after `smk stop`. The next `smk` command starts it again.
- To keep one program out of it entirely, start it with `NO_PROXY=*` (or `HTTPS_PROXY` empty). It then can't use keys.

## Install

**macOS / Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/arpatell/smokescreen/main/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/arpatell/smokescreen/main/install.ps1 | iex
```

That one line is the whole install. No admin rights or Rust needed. The script:

- downloads the prebuilt binary for your OS and CPU from the latest [release](https://github.com/arpatell/smokescreen/releases) and checks its SHA-256, and, if the GitHub CLI (`gh`) is installed and signed in, its signed build provenance (proof it was built by this repo's release workflow on GitHub's runners). `SMK_REQUIRE_ATTESTATION=1` makes that check required;
- puts `smk` on your PATH (Windows: your user PATH; macOS and Linux: `~/.local/bin`, added to `~/.zshrc`, `~/.bashrc` and `~/.profile`);
- starts the safe now and whenever you log in;
- sets the global variables (the placeholders, `HTTPS_PROXY` and the certificate settings below);
- opens the Smokescreen window so you can choose your passphrase (8+ characters, not one of the 100,000 most common).

When you add a key for a domain smk hasn't seen, it makes a local certificate authority for that domain alone (X.509 name constraints), so even if one were stolen it couldn't stand in for your bank or email, or for any of your other keys' sites.

Nothing asks you to approve them: smk doesn't put them in your operating system's certificate store (which would show a security warning for each one). Programs find them through the settings smk sets for every program (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `CURL_HOME`, whose `.curlrc` points Windows curl at them). Each renews itself six months after it was made, at the next unlock, with nothing to approve. (Each is valid for 13 months, and the safe also renews any that would expire within a month while you stay logged in.) **CERTIFICATES** in the window lists them one per row, with when each was made and renews: **RENEW** on a row renews that one now, **RENEW ALL** renews every one (each still separate).

Then open a new terminal so programs pick up the settings. A terminal app that was already open (Windows Terminal is an exception) may need restarting first, because new tabs copy the app's old environment.

Run the same line again to update; your vault is kept. Options, as environment variables: `SMK_VERSION=v1.0.0` (a specific release), `SMK_INSTALL_DIR` (another folder), `SMK_FROM=path/to/smk` (install a binary you already have, for example one built with `cargo build --release`).

**Using an AI agent?** Paste this repo's link and say "install smokescreen". Agent instructions are in [AGENTS.md](AGENTS.md).

**Then run `smk agents`.** It tells the AI agents on your computer that smk exists, so "add Helius to smk" works in any project without explaining. It adds a short note to the global rules file of Claude Code, Codex, Gemini CLI and Copilot CLI, whichever you have. `smk agents --dry-run` shows the note and the files first (and is where to copy it from for any other agent); `smk agents --remove` takes it out.

## Commands

| Command | What it does |
|---|---|
| `smk set NAME` | Paste a key's value, not shown. Its site is the one set up for it (or a well-known name's); `smk set NAME - "site"` names one. |
| `smk NAME "value" "site"` | Add a key, sent only to that site. Either order works. Several sites go in one list with commas: `"site1,site2"`; `*.example.com` covers its subdomains. Well-known names (OpenAI, Anthropic, Gemini, GitHub, Stripe and about 20 more) need no site. |
| `smk NAME - "site" < file` | The same, with the value read from stdin. |
| `smk NAME "site"` | Set up a key's site (or sites) now, its value later. Agents can do this. Until it has a value, running it again changes the sites. |
| `smk NAME "value"` | Add the value of a key set up that way. Shows its site and asks y/N first. |
| `smk reserve NAME "site"` | Only the site, spelled out: refuses anything that isn't a site, so it's a safe command to allow an agent. |
| `smk set NAME "value" ["site"]` | Only the value, spelled out: never takes it for a site. |
| `smk list [--json]` | Names, sites and dates. Never values. |
| `smk import FILE...` | Add every key from dotenv files. |
| `smk import --find [DIR]` | Find every dotenv file under DIR (skipping `node_modules`, `.git`, build folders and templates like `.env.example`) and add their keys. |
| `--dry-run` | With any command that adds: check it and show the outcome, changing nothing. |
| `--clear` | After an import, replace each value in the file with its placeholder. |
| `smk reveal NAME` | Show a value, in the window, after your passphrase. |
| `smk rotate NAME` | Replace a value: your passphrase, then the new value, typed in this terminal (neither shown). Its sites stay the same. Run by a program, it opens the window. |
| `smk sites NAME` | Change where a key may be sent, in the window. |
| `smk rm NAME` | Delete a key, in the window. |
| `smk ui` | Open the window. |
| `smk unlock` | Type your passphrase in this terminal (not shown) so programs can use keys. Seeing or changing a key still needs it in the window. |
| `smk status` / `start` / `stop` | The safe. |
| `smk agents [--remove]` | Tell your AI agents about smk, in their global rules. |
| `smk uninstall` | Undo the install: startup entry, PATH, global variables, certificate, the note from `smk agents`. |
| `smk COMMAND --help` | More about one command. |

A site can be a host (`api.example.com`), a full URL (`https://api.example.com/v1`, only its host is kept) or `*.example.com`.

To use a key in a config file or a command, write its placeholder where the key would go:

```text
curl -H "Authorization: Bearer smk:ACME_API_KEY" https://api.acme.com/v1/me
{"headers": {"Authorization": "Bearer smk:ACME_API_KEY"}}
```

Adding is allowed without your passphrase, so an agent can move all your keys in for you. Anything that replaces, deletes or redirects an existing key needs you, in the window.

Names follow environment-variable rules: letters, digits and `_`, not starting with a digit. System variables (`PATH`, `HOME`, the proxy settings and so on) are refused.

## Which programs work

Anything that sends the key over HTTPS in a header or the URL, and that uses `HTTPS_PROXY`. The usual places (`Authorization: Bearer …`, `X-Api-Key`, Basic auth, `?api_key=`) work for every key. For an API that wants it somewhere else, say where when you set the key up (your agent finds it in the docs), and smk puts it exactly there:

```sh
smk ACME_API_KEY "api.acme.com" --header api_key
smk ALCHEMY_API_KEY "https://eth-mainnet.g.alchemy.com/v2/{key}"
```

If a program puts a key in any other place, smk sends only the placeholder, and the window asks you to **allow** or **deny** that place.

This covers most API keys and most tools:

- Python (`requests`, `httpx`, the OpenAI and Anthropic SDKs), Node 24+ (`fetch`), and curl (Windows' own curl too).
- Not: programs that only trust the operating system's certificate store, such as PowerShell's `Invoke-WebRequest`/`Invoke-RestMethod` and other .NET programs, or Go programs on Windows. They refuse smk's certificate: their first request to a key's site fails, after which smk lets their traffic to that site through untouched, so they never get the key.
- Node before 24 ignores `HTTPS_PROXY` unless the program sets up a proxy agent.

What it can't protect: secrets a program must hold itself, such as a database password, an SSH key or a signing key. Keep those somewhere else.

## Security

### What stops an agent (or any program running as you)

Tested on Windows. macOS and Linux have most of these protections written but untested (see the last point under "What it does not stop").

| It tries to... | What happens |
|---|---|
| print the environment variable | it gets `smk:NAME` |
| read `~/.smokescreen/vault.json` | names and sites only; values are encrypted |
| read the safe's memory, inject code, debug it, hijack its threads | refused by Windows (the safe's process and threads are locked) |
| load a DLL into the safe through a window hook | refused (the safe loads only Microsoft-signed DLLs and no hooks) |
| send the key to its own server | the safe only adds a key for that key's own sites, only over HTTPS on port 443 |
| put the key somewhere the site shows it to others, like a file name or a message, and read it there | the safe adds a key only in the standard auth headers and URL parameters, or in the exact place you approved for it; never in a request's body |
| smuggle a second request past the safe, so the key lands in data the site stores (CWE-444) | requests on a key's connection are parsed strictly; two lengths, stray line breaks, folded or malformed headers and odd encodings close the connection |
| make a site echo the key back | echoes are masked before the program sees them: as is, JSON-escaped, percent-encoded or base64, even when split across chunks, reads or WebSocket frames. Compressed replies can't be checked, so they are refused (502) |
| guess a key a character at a time by watching for the masking's pause | after 3 such pauses that key is no longer sent until you type your passphrase again |
| add a junk key that garbles replies, like a one-character value | values under 8 characters are kept, but never sent or masked |
| bind a key to `*.github.io` or `*.co.uk` (anyone's site) | refused: wildcards over public suffixes ([Public Suffix List](https://publicsuffix.org)) |
| crash the safe to get a dump of its memory | a crash ends it at once, without a crash dump or error report |
| `smk get`, `smk reveal` | no command prints a value; reveal opens the window and needs your passphrase |
| run `smk unlock` or `smk rotate` and type into it, or pipe a passphrase in | refused: they only ask in a terminal a person types in, and otherwise open the window |
| guess your passphrase by asking the safe to unlock or rotate | each guess takes about a second; after 5 wrong ones the safe waits a minute, twice as long after each further 5, up to an hour |
| type your passphrase or click buttons in the window | ignored: only physical keyboard and mouse input counts (Windows) |
| screenshot or screen-record the window | the window is excluded from capture |
| read the window through accessibility APIs | it exposes no text |
| replace or delete a key, or change its sites | needs your passphrase: in the window, or typed in your own terminal for `smk rotate` |
| pretend to be the safe to receive a key | `smk` only sends values to a safe that is this same binary and locked (Windows; not yet on macOS and Linux) |
| swap its own public key into `vault.json` | the safe only encrypts to the key your passphrase proved, and refuses |
| edit a key's sites in `vault.json` | detected; that key is never used until you fix it |
| use the safe's control port from a web page | refused (custom header, no Origin, Host checked) |

### What it does not stop

Be clear-eyed about these:

- **Agents can use your keys.** That's the point: if a program can call OpenAI with your key, so can an agent. What it can't do is *take* the key away. If a site lets one key create others (admin keys), an agent can use that to make a new key it can read. Don't add keys with that power.
- **A keylogger or a fake window.** A program running as you can record your keyboard, or draw a convincing fake Smokescreen window to phish your passphrase. With the passphrase and a copy of `vault.json` it could decrypt your keys. Only type your passphrase when *you* asked for the window or it says a program you're running needs a key.
- **The clipboard.** If you copy a key from a website to paste it into smk, it sits on your clipboard (and in Windows clipboard history) where any program can read it. Typing it, or turning off clipboard history, avoids that.
- **Keys passed as arguments.** `smk NAME "value"` removes that line from the PowerShell, bash, zsh and fish history files, and the safe removes it again if a shell writes it back (bash does when it closes). But the terminal window still shows it, and the up arrow brings it back, until you close it; and other programs can see a command line while it runs. Use `smk set NAME` instead (it asks for the value and doesn't show it), the window's ADD, or pipe it in: `smk NAME - "site" < file`.
- **A site that transforms a key before echoing it** in some other way (hex, reversed, hashed is fine) won't be masked.
- **What `vault.json` plus your passphrase gives.** Whoever has both has your keys, and smk's certificate authorities. Those can only vouch for the domains your keys go to (X.509 name constraints, which Windows, OpenSSL and rustls enforce), never for your bank or email.
- **Admin rights.** A program running as administrator can get around everything here.
- **Anything that can replace the `smk` program itself** could make the next version record what you type. Keep `smk` where only you install software.
- **Weak passphrases.** `vault.json` can be copied and guessed at offline. Each guess costs about a second (scrypt), but a long passphrase is what actually protects you.
- **macOS and Linux** are written but not yet tested. On them the safe blocks debugging and memory reads, but the window's fake-input check is Windows-only so far. Help is welcome: see the [macOS issue](https://github.com/arpatell/smokescreen/issues?q=is%3Aissue+macOS).

### Post-quantum

- **At rest:** every value is encrypted with [age](https://age-encryption.org) to a post-quantum hybrid key (ML-KEM-768 + X25519). The private key is encrypted with your passphrase (scrypt).
- **On the wire:** the safe's own TLS connections to your APIs offer the post-quantum hybrid X25519MLKEM768 first ([rustls](https://github.com/rustls/rustls) with aws-lc-rs). Servers that support it (Cloudflare, Google and others) use it.

Post-quantum encryption only matters if the key can't simply be taken from your computer. The rest of this design is what stops that.

## Files

| Path | What |
|---|---|
| `~/.smokescreen/vault.json` | The vault. Back it up; without your passphrase it's useless to anyone. |
| `~/.smokescreen/ca/<domain>.pem` | smk's local certificate authorities (public part), one per domain, each limited to that domain. |
| `~/.smokescreen/curl/.curlrc` | Points curl at smk's certificate bundle (`CURL_HOME`). |
| `~/.smokescreen/ca.pem`, `ca-bundle.pem` | All of them in one file, and a bundle of them plus the standard roots, for programs that read `SSL_CERT_FILE` and friends. |
| `~/.smokescreen/env-backup.json` | What your global variables were before smk, so `smk uninstall` can put them back. |

Set `SMOKESCREEN_HOME` to keep these somewhere else, and `SMOKESCREEN_PORT` to use another port (default 47321).

## Recovery without smk

The vault uses standard age formats, so the [age CLI](https://github.com/FiloSottile/age) (v1.3+, for post-quantum keys) can read it:

```sh
jq -r .identity ~/.smokescreen/vault.json | base64 -d | age -d > key.txt    # asks for your passphrase
jq -r .secrets.OPENAI_API_KEY.value ~/.smokescreen/vault.json | base64 -d | age -d -i key.txt   # {"n":name,"h":sites,"v":value}
rm key.txt
```

## Uninstall

`smk uninstall` stops the safe, removes it from login and from your PATH, puts your global variables back as they were and removes any certificate an older smk put in your system's store. Then delete the `smk` binary. Your vault stays in `~/.smokescreen` until you delete that too.

## Development

```sh
cargo build --release          # target/release/smk
cargo test                     # unit tests
cargo clippy --all-targets -- -D warnings
```

The end-to-end suites in [tests/e2e](tests/e2e) run the real binaries with throwaway vaults and dummy keys: everything a user, an agent and a program do, plus the attacks a rogue agent could try. They are Windows-only so far; `python tests/e2e/run_all.py` builds and runs them all. Every push and pull request runs the unit tests on Windows, macOS and Linux, the end-to-end suites on Windows, and a check of the dependencies against the RustSec advisory database.

Contributions are welcome, macOS and Linux support most of all: see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). The window uses Barlow Condensed and JetBrains Mono, both under the SIL Open Font License, and the common-passphrase check uses the NCSC list from [SecLists](https://github.com/danielmiessler/SecLists) (MIT); see [licenses/](licenses/).
