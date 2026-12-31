"""Build smk and run every end-to-end suite (Windows).

    python tests/e2e/run_all.py            # build, then run all suites
    python tests/e2e/run_all.py --no-build # use the binaries already built
    python tests/e2e/run_all.py functional security   # only these suites
    python tests/e2e/run_all.py --serial   # one suite at a time, output live

The suites run at the same time (each has its own port, folder and
off-screen window); their lines are printed as they come, tagged with the
suite's name. A suite still running after 15 minutes is stopped and fails.
Exit code 0 only if every suite passed.
"""
import os, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SUITES = ['functional', 'certificates', 'cert_popup', 'confirm', 'unlock', 'spots', 'passphrase', 'security']
SUITE_TIMEOUT = int(os.environ.get('SMK_SUITE_TIMEOUT') or 15 * 60)  # seconds; the slowest suite takes under 3 minutes


def build():
    steps = [
        ['cargo', 'build', '--release', '--locked'],
        ['cargo', 'build', '--release', '--locked', '--features', 'e2e', '--target-dir', 'target/e2e'],
        ['cargo', 'build', '--release', '--manifest-path', 'tests/e2e/hookdll/Cargo.toml'],
    ]
    # The builds run at once (the two smk builds use separate target folders).
    # Each writes to its own file, never a pipe: one build can wait for
    # another's lock on Cargo's download cache, and a build stuck on a full
    # pipe nobody is reading would then hold up both for good.
    logs = REPO / 'target' / 'e2e-out' / 'build'
    logs.mkdir(parents=True, exist_ok=True)
    done = REPO / 'target' / 'e2e-out' / 'build-ok'   # CI saves its build cache only if this exists
    done.unlink(missing_ok=True)

    def start(i, cmd):
        f = open(logs / f'build-{i}.log', 'w', encoding='utf-8', errors='replace')
        return subprocess.Popen(cmd, cwd=REPO, stdout=f, stderr=subprocess.STDOUT), f

    procs = [(i, cmd, *start(i, cmd)) for i, cmd in enumerate(steps)]
    outs = []
    for i, cmd, p, f in procs:
        code = p.wait()
        f.close()
        outs.append((i, cmd, code))
    failed = False
    for i, cmd, code in outs:
        out = (logs / f'build-{i}.log').read_text(encoding='utf-8', errors='replace')
        print('$', ' '.join(cmd), flush=True)
        print(out, flush=True)
        if code != 0:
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
    done.write_text('ok')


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
        # A suite that hangs is stopped (with everything it started) and
        # reported, instead of holding up the run until the job times out.
        timed_out = threading.Event()

        def stop():
            timed_out.set()
            subprocess.run(['taskkill', '/T', '/F', '/PID', str(p.pid)], capture_output=True)
        timer = threading.Timer(SUITE_TIMEOUT, stop)
        timer.start()
        if serial:
            print(f'\n=== {name}', flush=True)
        lines = []
        for line in p.stdout:
            # Live: each line as it comes, tagged with its suite when they run at once.
            print(line if serial else f'[{name}] {line}', end='', flush=True)
            lines.append(line.rstrip())
        code = p.wait()
        timer.cancel()
        secs = time.time() - t0
        if timed_out.is_set():
            lines.append(f'TIMEOUT: stopped after {SUITE_TIMEOUT // 60} minutes')
            code = code or 1
        with lock:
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
