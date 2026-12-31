"""`smk unlock`: the passphrase typed in a real terminal (ConPTY), never shown, and refused to programs."""
import sys, time, json
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
from winpty import PtyProcess
s = Smk(E2E, 'unlock', 47975, capture=True)
import atexit; atexit.register(lambda: s.kill())
PASS = 'correct-horse-9'
s.run('ui'); h = s.hwnd(); time.sleep(1.5)
for _ in range(3):
    post_text(h, PASS + '\t' + PASS + '\n')
    if s.wait(lambda: (s.status() or {}).get('unlocked'), 5): break
s.run('API_KEY', 'unlock-dummy-value-1', 'httpbin.org')
# Start again: locked, the window asking for the passphrase.
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start')
s.wait(lambda: s.status(), 10)
check('a new safe starts locked', (s.status() or {}).get('unlocked') is False, s.status())
h = s.hwnd(timeout=15)

def term(line):
    p = PtyProcess.spawn([E2E, 'unlock'], env=s.env)
    out, t0 = '', time.time()
    while time.time() - t0 < 20 and 'Passphrase' not in out:
        try: out += p.read(4096)
        except EOFError: break
    if line is not None:
        p.write(line + '\r\n')
    t0 = time.time()
    while p.isalive() and time.time() - t0 < 30:
        try: out += p.read(4096)
        except EOFError: break
    while True:
        try: out += p.read(4096)
        except EOFError: break
    return p.exitstatus, out

code, out, err = s.run('unlock')
check('run by a program (no terminal): nothing is asked and nothing unlocks', code != 0 and 'Passphrase' not in out + err
      and (s.status() or {}).get('unlocked') is False, (code, out, err))
code, out, err = s.run('unlock', input=PASS + '\n')
check('...even with the passphrase piped in', code != 0 and (s.status() or {}).get('unlocked') is False, (code, out, err))
code, out = term('not-the-passphrase-1')
check('a wrong passphrase in the terminal is refused, with tries left', code != 0 and '4 tries left' in out
      and (s.status() or {}).get('unlocked') is False, (code, out))
check('...and what was typed is not shown', 'not-the-passphrase-1' not in out, out)
code, out = term(PASS)
check('the right passphrase unlocks: programs can use keys', code == 0 and 'Unlocked' in out
      and (s.status() or {}).get('unlocked') is True, (code, out))
check('...and is not shown', PASS not in out, out)
check('...and the window asking for it goes away', s.wait(lambda: not user32.IsWindowVisible(h), 5))
code, out, err = s.run('unlock')
check('unlocking again says so', code == 0 and 'Already unlocked' in out, (code, out, err))
# Guessing through the safe directly (any program can) slows down.
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start'); s.wait(lambda: s.status(), 10)
codes = [s.call('POST', '/smk/unlock', {'passphrase': f'guess-{i}-xxxx'})[0] for i in range(6)]
check('five wrong guesses, then the safe makes guessers wait', codes[:5] == [403] * 5 and codes[5] == 429, codes)
code, body = s.call('POST', '/smk/unlock', {'passphrase': PASS})
check('...even with the right passphrase, until the wait is over', code == 429 and (s.status() or {}).get('unlocked') is False, (code, body))
summary()
