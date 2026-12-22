"""Build smk and run every end-to-end suite (Windows).

    python tests/e2e/run_all.py            # build, then run all suites
    python tests/e2e/run_all.py --no-build # use the binaries already built
    python tests/e2e/run_all.py functional security   # only these suites
    python tests/e2e/run_all.py --serial   # one suite at a time, output live

The suites run at the same time (each has its own port, folder and
off-screen window); each one's output is printed when it finishes.
Exit code 0 only if every suite passed.
"""
import os, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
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
    # The two smk builds use separate target folders: build them at once.
    # Each one's output is printed when it finishes.
    procs = [(cmd, subprocess.Popen(cmd, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding='utf-8', errors='replace')) for cmd in steps]
    outs = [(cmd, p.communicate()[0], p.returncode) for cmd, p in procs]
    failed = False
    for cmd, out, code in outs:
        print('$', ' '.join(cmd), flush=True)
        print(out, flush=True)
        if code != 0:
            # Builds side by side can run short of memory: try once more alone.
            print('build failed; trying it again on its own', flush=True)
            again = subprocess.run(cmd, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, encoding='utf-8', errors='replace')
            print(again.stdout, flush=True)
            if again.returncode != 0:
                annotate('build (' + ' '.join(cmd[2:]) + ')', again.stdout.splitlines()[-30:])
                failed = True
            else:
                annotate_note(f'build ({" ".join(cmd[2:])}) failed side by side, passed alone',
                              out.splitlines()[-20:])
    if failed:
        sys.exit('build failed')


def annotate(name, tail):
    """On GitHub Actions, show a failed suite's last lines as an annotation
    (annotations can be read without signing in; logs can't)."""
    if not os.environ.get('GITHUB_ACTIONS'):
        return
    fails = [l for l in tail if l.startswith('FAIL ') or 'Error' in l or 'error' in l or 'Traceback' in l]
    text = '\n'.join((fails[:8] + ['---'] if fails else []) + tail[-15:])
    text = text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print(f'::error title=e2e {name} failed::{text}', flush=True)


def annotate_note(title, lines):
    """A warning annotation: something to look at that didn't fail the run."""
    if not os.environ.get('GITHUB_ACTIONS'):
        return
    text = '\n'.join(lines).replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print(f'::warning title={title}::{text}', flush=True)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    if sys.platform != 'win32':
        sys.exit('The end-to-end suites drive the Windows window so far. Porting them is welcome: see the macOS issue.')
    if '--no-build' not in sys.argv:
        build()
    serial = '--serial' in sys.argv
    lock = threading.Lock()

    def run(name):
        t0 = time.time()
        p = subprocess.Popen([sys.executable, '-u', str(HERE / f'{name}.py')], cwd=HERE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding='utf-8', errors='replace')
        if serial:
            print(f'\n=== {name}', flush=True)
        lines = []
        for line in p.stdout:
            if serial:
                print(line, end='', flush=True)
            lines.append(line.rstrip())
        code = p.wait()
        secs = time.time() - t0
        with lock:
            if not serial:
                print(f'\n=== {name} ({secs:.0f}s)', flush=True)
                print('\n'.join(lines), flush=True)
            if code != 0:
                annotate(name, lines[-30:])
        return name, code, secs

    names = args or SUITES
    with ThreadPoolExecutor(max_workers=1 if serial else len(names)) as pool:
        results = list(pool.map(run, names))
    print('\n=== summary')
    for name, code, secs in results:
        print(f"{'PASS' if code == 0 else 'FAIL'}  {name}  ({secs:.0f}s)")
    sys.exit(0 if all(code == 0 for _, code, _ in results) else 1)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        import traceback
        annotate('runner', traceback.format_exc().splitlines())
        raise
