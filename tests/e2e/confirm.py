"""The y/N question when filling in a key set up with only its site, in a real terminal (ConPTY)."""
import sys, time, json
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
from winpty import PtyProcess
s = Smk(E2E, 'confirm', 47961, capture=True)
import atexit; atexit.register(lambda: s.kill())
s.run('ui'); h = s.hwnd(); time.sleep(1.5)
for _ in range(3):
    post_text(h, 'correct-horse-9\tcorrect-horse-9\n')
    if s.wait(lambda: (s.status() or {}).get('unlocked'), 5): break
fake = SCR / 't' / 'confirm' / 'fakehome'; (fake / 'AppData').mkdir(parents=True, exist_ok=True)
env = dict(s.env, USERPROFILE=str(fake), APPDATA=str(fake / 'AppData'))
VAL = 'confirm-dummy-value-3'
hist = fake / '.bash_history'

def term(args, answer):
    hist.write_text(f'ls\nsmk ASK_KEY {VAL}\n')
    p = PtyProcess.spawn([E2E, *args], env=env)
    out, t0 = '', time.time()
    while time.time() - t0 < 20 and '[y/N]' not in out:
        try: out += p.read(4096)
        except EOFError: break
    if answer is not None:
        p.write(answer + '\r\n')
    t0 = time.time()
    while p.isalive() and time.time() - t0 < 20:
        try: out += p.read(4096)
        except EOFError: break
    while True:
        try: out += p.read(4096)
        except EOFError: break
    return p.exitstatus, out

def pending():
    return {k['name']: k for k in json.loads(s.run('list', '--json')[1])}.get('ASK_KEY', {})

s.run('ASK_KEY', 'httpbin.org')
code, out = term(['ASK_KEY', VAL], 'n')
check('the terminal shows the site and asks first', 'Send ASK_KEY only to httpbin.org? [y/N]' in out, out)
check('answering n saves nothing', code != 0 and pending().get('pending') is True and 'nothing saved' in out, (code, out))
check('...and still removes the value from shell history', VAL not in hist.read_text() and 'ls' in hist.read_text(), hist.read_text())
code, out = term(['ASK_KEY', VAL], '')
check('just pressing Enter saves nothing', code != 0 and pending().get('pending') is True, (code, out))
code, out = term(['ASK_KEY', VAL], 'y')
check('answering y adds it, to the site shown', code == 0 and 'sent only to httpbin.org' in out and not pending().get('pending'), (code, out))
check('the value is never printed', VAL not in out)
s.run('NEW_KEY2', 'httpbin.org')
code, out = term(['NEW_KEY2', VAL, 'postman-echo.com'], None)
check('naming the site yourself needs no question', code == 0 and '[y/N]' not in out and 'postman-echo.com' in out, (code, out))
code, out, err = s.run('ASK2_KEY', 'httpbin.org'); code, out, err = s.run('ASK2_KEY', VAL)
check('no terminal (a script or agent): no question, as before', code == 0 and 'httpbin.org' in out, out + err)
sys.exit(0 if summary() else 1)
