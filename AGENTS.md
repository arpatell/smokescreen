# Smokescreen: instructions for AI agents

Smokescreen (`smk`) lets the user's programs and agents (you) use API keys by **name** without anyone seeing the **values**. Every key appears in the environment as a placeholder, `NAME=smk:NAME`. When a program sends that placeholder over HTTPS to the key's own site, smk's background process (the safe) swaps in the real key on the way out. Follow these rules exactly.

## Install

1. Check: `smk --version`. If it prints `smk <version>`, skip to step 3.
2. Install the prebuilt binary (no Rust or other runtime needed):
   - macOS / Linux: `curl -fsSL https://raw.githubusercontent.com/arpatell/smokescreen/main/install.sh | sh`
   - Windows PowerShell: `irm https://raw.githubusercontent.com/arpatell/smokescreen/main/install.ps1 | iex`

   The script needs no input. It puts `smk` on PATH, starts the safe and opens the Smokescreen window. **Tell the user to choose their passphrase in that window.** You cannot do this step and must never ask for the passphrase. In PowerShell, `smk` works in the same window straight away; elsewhere use the full path the script printed until a new terminal is opened.
3. Run `smk status`. If it says the vault is not created, ask the user to run `smk ui` and set a passphrase there.
4. Programs started before the install don't see the new variables. Tell the user to open a new terminal (and restart you, the agent, if you were started before the install).
5. Offer to run `smk agents`, so that you and other agents know about smk in every project. It adds a short note to the user's global rules files (`smk agents --dry-run` shows it), so ask first.

## Rules

- Never ask the user for their passphrase or for a key's value, and never try to obtain either. There is no command that prints a value; don't look for one.
- Never print, `cat`, grep or otherwise read the values in dotenv files. Let `smk import` read them.
- Don't put a value in a command argument when you can avoid it: use `smk import`, or pipe from a file the user pointed you at, `smk NAME - "api.example.com" < file`.
- You may add keys and import. You cannot replace, delete or redirect an existing key: `smk rm`, `smk sites` and `smk reveal` only open the window for the user, and so does `smk rotate` when you run it. Tell the user what to approve. To replace a key's value, ask them to run `smk rotate NAME` in a terminal of their own (it asks for their passphrase and the new value, showing neither); never run it in a terminal for them.
- If a command says the safe needs unlocking, ask the user to type their passphrase in the Smokescreen window, or to run `smk unlock` in a terminal of their own. Never run `smk unlock` yourself and never ask them to type the passphrase to you. Don't retry in a loop.

## Set up a key for the user (site now, value later)

When the user wants to use a service and hasn't added its key, set the key up with its site and let them add the value:

1. Check the service's official docs for how the key is sent, **before** asking the user for anything. smk can't deliver a key that:
   - goes in the request's body (many OAuth client secrets) or in WebSocket messages;
   - signs requests instead of being sent (AWS access keys, webhook signing secrets);
   - is used for anything but HTTPS on port 443 (databases, SSH, gRPC, `http://`);
   - is used by a program that ignores `HTTPS_PROXY` or refuses a key that doesn't look right (`smk:NAME` is what it holds).

   If so, tell the user that smk can't be used for this key and why. Don't have them add a key that won't work.
2. Find the API's host in the service's official docs (for example `mainnet.helius-rpc.com`, `api.openai.com`). Use the host programs actually call, not the docs or dashboard site.
3. Run `smk reserve NAME "host"`, for example `smk reserve HELIUS_API_KEY "mainnet.helius-rpc.com"`. A full URL works too (only its host is kept), and so does `*.example.com`. A key used on several hosts takes them all, in one list with commas: `smk reserve HELIUS_API_KEY "mainnet.helius-rpc.com,devnet.helius-rpc.com"`. Add `--dry-run` to check a command without changing anything. Use the name the service's docs or SDK expect. Running it again changes the sites, as long as no value has been added yet.
4. If the docs put the key anywhere but `Authorization`, an `X-Api-Key`-style header or `?api_key=`-style URL parameter, say exactly where in the same command. Copy it from the docs, don't guess:
   - another header: `smk reserve NAME "api.example.com" --header api_key`
   - in the URL's path: `smk reserve NAME "https://api.example.com/v2/{key}"`
   - another URL parameter: `smk reserve NAME "https://api.example.com/data?appid={key}"`
5. Tell the user to run `smk set NAME` in their own terminal. It shows them the site (and the place, if you gave one), asks y/N, then asks for the key without showing it. Never ask them to paste it to you, and never run `smk set` yourself.
6. `smk list` shows `NO VALUE` until they have. Once it has a value, you can't change its site; only the user can, in the window (`smk sites NAME`).

## Use a key

- See what exists: `smk list` or `smk list --json` (`[{"name", "sites", "updated", "pending", "tampered"}]`; `pending: true` means it has a site but no value yet).
- Write code that reads the environment variable as usual (`process.env.OPENAI_API_KEY`, `os.environ["OPENAI_API_KEY"]`) and sends it in an auth header. Run the program normally; no wrapper needed.
- In a config file or a command, write the placeholder where the key would go: `"Authorization": "Bearer smk:NAME"`.
- The program must make HTTPS requests through `HTTPS_PROXY` (Python requests/httpx, the OpenAI and Anthropic SDKs, Node 24+ fetch and curl all do). The value it holds is the placeholder; the real key is added in the standard places and the ones set up for that key, only for the key's own sites.
- Every key has a site. An old key listed with no site is never sent: ask the user to set one with `smk sites NAME`.
- If a request fails with an auth error, run `smk status`. After a login the safe waits for the user's passphrase in the window, or it may be stopped (`smk start`). `Not sent: ...` means you put the key in a place it isn't set up for: check that place in the API's docs. If it is right, ask the user to click ALLOW in the Smokescreen window, then send the request again. If it is wrong, tell them to click DENY.
- Every key works in `Authorization`, `X-Api-Key`-style headers (`Api-Key`, `X-<Vendor>-Api-Key`, `X-<Vendor>-Token`) and key URL parameters (`key`, `api-key`, `api_key`, `token`, `access_token`). Anywhere else only if it was set up for that key (see above) or the user allowed it. It is never added to a request's body.
- A 502 saying the site "sent a compressed reply" means the site ignored smk's request for an uncompressed one. Nothing to fix on your side; tell the user.
- A value under 8 characters is saved but never sent to a site (programs can't use it). A wildcard site may not cover a public suffix (`*.github.io`, `*.co.uk`): name the exact host.
- Use Python, Node or curl for requests that need a key. PowerShell's `Invoke-WebRequest`/`Invoke-RestMethod` and other .NET programs only trust the Windows certificate store, which smk doesn't use, so they never get the key.
- If a program fails with a certificate error, it doesn't read smk's settings (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_HOME`). Point it at the file in `SSL_CERT_FILE`.

## Migrate all of the user's keys

```sh
smk import --find <dir> --dry-run    # 1. which files and names would be imported
smk import --find <dir>              # 2. import them (names already in the vault are left alone)
smk list                             # 3. confirm
smk import --find <dir> --clear      # 4. only after the user agrees: replace each value in those files with smk:NAME
```

- `--find` searches `<dir>` recursively for `.env` and `.env.*` files, skipping `node_modules`, `.git`, build folders and templates (`.env.example`, `.env.sample`, ...). To import specific files: `smk import path/one path/two`.
- Well-known names (OPENAI_API_KEY, ANTHROPIC_API_KEY, GITHUB_TOKEN, STRIPE_SECRET_KEY and others) get their site automatically. For other names, find the service's API host in its docs and pass it: `smk import FILE NAME=api.example.com`. Names without a site are skipped and listed.
- When two files hold the same name with different values, the first is imported and the other reported. Tell the user.
- To add one key: `smk NAME - "api.example.com"` with the value on stdin.

## Exit codes and output

- `0` success; `1` error, with a one-line message on stderr starting `smk:`.
- `smk NAME - "site"` reads the value from stdin until it closes, so always pipe or redirect one. Commands that need the user open the Smokescreen window and return straight away.
