# End-to-end tests

These suites run the real `smk` binaries against real HTTPS sites (httpbin.org and postman-echo.com) with throwaway vaults and dummy keys. They never touch your own vault: each suite uses its own `SMOKESCREEN_HOME` under `target/e2e-out/` and its own port, and sets nothing globally.

They are Windows-only so far, because they drive the Smokescreen window with Windows messages. The window is placed off screen and its frames are written to a file, so the suites don't take over your screen while they run.

| Suite | What it covers |
|---|---|
| `functional.py` | What a user, an agent and a program do: creating the vault and unlocking in the window, adding keys (with a site, site-only, value-only), the key swap on the wire (Python `requests`, `httpx`, Node `fetch`, curl), masking of keys a site echoes back (as is and base64), refusing an ambiguous (smuggled) request, reveal, rotate, delete, LOCK, and restarts. |
| `security.py` | What a same-user program (a rogue agent) could try: attaching a debugger, injecting a DLL through a window hook, opening the safe to read or write its memory, editing or swapping keys in `vault.json`, a fake safe or another binary on the port, a web page using the control port, asking every endpoint for a value, reading the CLI while it waits for a value; and that the safe can still be force-killed. With `--screen` (which does take over the screen): the window is excluded from screenshots, exposes no accessibility text, and ignores posted and `SendInput` keystrokes and clicks. |
| `certificates.py` | The per-domain certificate authorities: one per domain, RENEW and RENEW ALL in the app, nothing added to the Windows certificate store, curl and Python still work. |
| `cert_popup.py` | The CERTIFICATES pop-up: one row per certificate, nothing cut off, scrolling, and automatic six-month renewal (shortened to 20 seconds in the test build). |
| `confirm.py` | The `[y/N]` question when a key's value is added in a real terminal (ConPTY), and the shell-history scrub. |
| `unlock.py` | `smk unlock` and `smk rotate`: the passphrase (and a new value) typed in a real terminal (ConPTY) are never shown; programs and pipes can't use them; a rotated value is what programs send, keeping its site; guessing through the safe slows down. |
| `spots.py` | Where in a request a key may go: standard places, a header or URL place set up with the key, and the window's ALLOW and DENY for any other. |
| `passphrase.py` | Enter, double clicks and closing the window while the passphrase is checked: each counts once. |

## Run them

Needs Rust, Python 3.11+, Node 24+, curl and [Tesseract OCR](https://github.com/UB-Mannheim/tesseract/wiki) (on PATH, or set `TESSERACT`).

```powershell
python -m pip install -r tests/e2e/requirements.txt
python tests/e2e/run_all.py
```

`run_all.py` builds the release binary, the test build (`--features e2e`, which accepts synthetic input and uses a fast passphrase work factor; never shipped) and the hook test DLL at the same time, then runs the suites at the same time, printing each line as it comes, tagged with its suite. A suite still running after 15 minutes is stopped and fails. `--serial` runs one suite at a time with its output live; `--no-build` skips the builds; naming suites runs only those (`python tests/e2e/run_all.py functional`).

`security.py` first gives up every privilege but the one all programs have, so on an administrator account (such as GitHub's Windows runner) it still tests what an ordinary program could do.

Settings: `SMK_TEST_OUT` (where test homes and screenshots go), `SMK_E2E_BIN` and `SMK_REL_BIN` (other binaries).
