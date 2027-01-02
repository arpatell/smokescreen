"""`smk unlock` and `smk rotate`: the passphrase (and a new value) typed in a real terminal (ConPTY), never shown, and refused to programs."""
import sys, time, json, subprocess
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
from winpty import PtyProcess
s = Smk(E2E, 'unlock', 47975, capture=True)
import atexit; atexit.register(lambda: s.kill())
PASS = 'correct-horse-9'
create_vault(s, PASS)
s.run('API_KEY', 'unlock-dummy-value-1', 'httpbin.org')
OLD, NEW, NEW2 = 'hunter2-dummy-91', 'rotated-dummy-value-22', 'rotated-again-dummy-33'
s.run('PASS', OLD, 'httpbin.org')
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
# ---- smk rotate ----
def pty(args, answers):
    """Run smk in a real terminal; answer each prompt in turn."""
    p = PtyProcess.spawn([E2E, *args], env=s.env)
    out, t0 = '', time.time()
    for want, line in answers:
        while time.time() - t0 < 20 and want not in out:
            try: out += p.read(4096)
            except EOFError: break
        p.write(line + '\r\n')
    t0 = time.time()
    while p.isalive() and time.time() - t0 < 30:
        try: out += p.read(4096)
        except EOFError: break
    while True:
        try: out += p.read(4096)
        except EOFError: break
    return p.exitstatus, out

def sends(value):
    p = subprocess.run([PY, CLIENT, 'basic', value], env=s.proxy_env(), capture_output=True, text=True, timeout=120)
    try: return json.loads(p.stdout).get('status')
    except ValueError: return p.stdout + p.stderr

code, out, err = s.run('rotate', 'PASS')
check('smk rotate run by a program asks nothing and only opens the window', code == 0 and 'Passphrase' not in out + err
      and 'window' in out, (code, out, err))
code, out, err = s.run('rotate', 'PASS', input=PASS + '\n' + NEW + '\n')
check('...even with the passphrase and value piped in', code == 0 and 'Replaced' not in out and sends(OLD) == 200, (code, out, err))
for body, want in [({'name': 'PASS', 'value': NEW}, 400), ({'name': 'PASS', 'value': NEW, 'passphrase': PASS[::-1]}, 403)]:
    code, r = s.call('POST', '/smk/rotate', body)
    check(f'asking the safe to rotate without the passphrase is refused ({want})', code == want, (code, r))
check('...and the old value is still what programs send', sends(OLD) == 200)
code, out = pty(['rotate', 'PASS'], [('Passphrase', 'not-the-passphrase-2'), ('Paste the value', NEW)])
check('smk rotate in a terminal with a wrong passphrase changes nothing', code != 0 and 'wrong passphrase' in out
      and sends(OLD) == 200, (code, out))
code, out = pty(['rotate', 'PASS'], [('Passphrase', PASS), ('Paste the value', NEW)])
check('smk rotate in a terminal: passphrase, then the new value, replaces it', code == 0 and 'Replaced the value of PASS' in out
      and 'httpbin.org' in out, (code, out))
check('...showing neither', PASS not in out and NEW not in out, out)
check('...and programs now send the new value, not the old', sends(NEW) == 200 and sends(OLD) == 401)
check('...and the key keeps its site', [k['sites'] for k in json.loads(s.run('list', '--json')[1]) if k['name'] == 'PASS'] == [['httpbin.org']])
code, out = pty(['rotate', 'NOT_THERE'], [('[y/N]', 'n')])
check('rotating a key that is not there offers to add it', 'not in the vault' in out and 'Passphrase' not in out, (code, out))
# While locked: the passphrase unlocks too.
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start'); s.wait(lambda: s.status(), 10)
code, out = pty(['rotate', 'PASS'], [('Passphrase', PASS), ('Paste the value', NEW2)])
check('smk rotate while locked replaces it and says the safe is unlocked', code == 0 and 'Replaced' in out
      and 'unlocked the safe' in out and (s.status() or {}).get('unlocked') is True, (code, out))
check('...and programs send that value', sends(NEW2) == 200)
# Guessing through the safe directly (any program can) slows down.
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start'); s.wait(lambda: s.status(), 10)
codes = [s.call('POST', '/smk/unlock', {'passphrase': f'guess-{i}-xxxx'})[0] for i in range(6)]
check('five wrong guesses, then the safe makes guessers wait', codes[:5] == [403] * 5 and codes[5] == 429, codes)
code, body = s.call('POST', '/smk/unlock', {'passphrase': PASS})
check('...even with the right passphrase, until the wait is over', code == 429 and (s.status() or {}).get('unlocked') is False, (code, body))
summary()
