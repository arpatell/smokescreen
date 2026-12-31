# Contributing

Thanks for helping. Smokescreen guards people's API keys, so changes are held to one rule above the others: **no program running as the user (an agent included) may ever get a key's value or the passphrase.** If a change could weaken that, say so in the pull request.

## Before you open a pull request

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features e2e -- -D warnings
cargo test
```

On Windows, also run the end-to-end suites (see [tests/e2e](tests/e2e/README.md)):

```powershell
python -m pip install -r tests/e2e/requirements.txt
python tests/e2e/run_all.py
```

CI runs all of this on every pull request. A change to the safe, the proxy, the vault or the window should come with a test that fails without it.

## Where help is most wanted

**macOS and Linux.** smk is built and tested on Windows. The macOS and Linux code paths are written but have never been run; the end-to-end suites drive the window with Windows messages. See the open macOS issue for what needs doing.

## Ground rules

- Never print a value, write one to a log, or put one in an error message.
- The passphrase is typed only in the window, or hidden in a terminal a person types in (`smk unlock`, which only unlocks for programs). No command-line flag, file, pipe or environment variable for it.
- The `e2e` feature (synthetic input, a fast passphrase work factor) is for tests only and must never be needed by a release build.
- Keep dependencies few. New ones are checked against the RustSec advisory database in CI.
- Plain, direct wording in the CLI, the window and the docs.

## Releasing

In GitHub: **Actions > Release > Run workflow**, from `main`, and pick which part of the version goes up: `patch` for fixes (1.1.0 to 1.1.1), `minor` for new features (1.1.0 to 1.2.0), `major` for changes that break how smk is used (1.1.0 to 2.0.0). It builds what is on `main` at that moment, tags it, and publishes the release with its checksums and signed build provenance. Nothing needs committing first.
