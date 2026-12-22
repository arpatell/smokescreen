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
        code = subprocess.run([sys.executable, str(HERE / f'{name}.py')], cwd=HERE).returncode
        results.append((name, code, time.time() - t0))
    print('\n=== summary')
    for name, code, secs in results:
        print(f"{'PASS' if code == 0 else 'FAIL'}  {name}  ({secs:.0f}s)")
    sys.exit(0 if all(code == 0 for _, code, _ in results) else 1)


if __name__ == '__main__':
    main()
