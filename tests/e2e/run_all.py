"""Build smk and run every end-to-end suite (Windows).

    python tests/e2e/run_all.py            # build, then run all suites
    python tests/e2e/run_all.py --no-build # use the binaries already built
    python tests/e2e/run_all.py functional security   # only these suites

Exit code 0 only if every suite passed.
"""
import os, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SUITES = ['functional', 'certificates', 'cert_popup', 'confirm', 'security']


def build():
    steps = [
        ['cargo', 'build', '--release', '--locked'],
        ['cargo', 'build', '--release', '--locked', '--features', 'e2e', '--target-dir', 'target/e2e'],
        ['cargo', 'build', '--release', '--manifest-path', 'tests/e2e/hookdll/Cargo.toml'],
    ]
    for cmd in steps:
        print('$', ' '.join(cmd), flush=True)
        subprocess.run(cmd, cwd=REPO, check=True)


def annotate(name, tail):
    """On GitHub Actions, show a failed suite's last lines as an annotation
    (annotations can be read without signing in; logs can't)."""
    if not os.environ.get('GITHUB_ACTIONS'):
        return
    fails = [l for l in tail if l.startswith('FAIL ') or 'Error' in l or 'Traceback' in l]
    text = '\n'.join((fails[:8] + ['---'] if fails else []) + tail[-15:])
    text = text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print(f'::error title=e2e suite {name} failed::{text}', flush=True)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    if sys.platform != 'win32':
        sys.exit('The end-to-end suites drive the Windows window so far. Porting them is welcome: see the macOS issue.')
    if '--no-build' not in sys.argv:
        build()
    results = []
    for name in args or SUITES:
        print(f'\n=== {name}', flush=True)
        t0 = time.time()
        p = subprocess.Popen([sys.executable, '-u', str(HERE / f'{name}.py')], cwd=HERE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding='utf-8', errors='replace')
        tail = []
        for line in p.stdout:
            print(line, end='', flush=True)
            tail = (tail + [line.rstrip()])[-30:]
        code = p.wait()
        results.append((name, code, time.time() - t0))
        if code != 0:
            annotate(name, tail)
    print('\n=== summary')
    for name, code, secs in results:
        print(f"{'PASS' if code == 0 else 'FAIL'}  {name}  ({secs:.0f}s)")
    sys.exit(0 if all(code == 0 for _, code, _ in results) else 1)


if __name__ == '__main__':
    main()
