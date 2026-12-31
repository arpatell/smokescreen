"""The y/N question when filling in a key set up with only its site, in a real terminal (ConPTY)."""
import sys, time, json, subprocess
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
from winpty import PtyProcess
fake = SCR / 't' / 'confirm-home'
import shutil; shutil.rmtree(fake, ignore_errors=True); (fake / 'AppData').mkdir(parents=True)
# The safe cleans the history files of its own user: a throwaway one here.
s = Smk(E2E, 'confirm', 47961, capture=True, extra={'USERPROFILE': str(fake), 'APPDATA': str(fake / 'AppData')})
import atexit; atexit.register(lambda: s.kill())
h = create_vault(s)
env = s.env
VAL = 'confirm-dummy-value-3'
hist = fake / '.bash_history'

import re
def plain(out):
    """What the terminal shows, without its control codes: a cursor moved right
    is spaces (ConPTY may draw a space that way), the title and the rest go."""
    out = re.sub(r'\x1b\[(\d*)C', lambda m: ' ' * int(m.group(1) or 1), out)
    out = re.sub(r'\x1b\][^\x07\x1b]*(\x07|\x1b\\)', '', out)
    return re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', out)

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
    return p.exitstatus, plain(out)

def keys_now():
    return {k['name']: k for k in json.loads(s.run('list', '--json')[1])}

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
s.run('reserve', 'ASK4_KEY', 'httpbin.org', '--header', 'api_key')
code, out = term(['ASK4_KEY', VAL], 'n')
check('a place the agent named is part of the question', 'Send ASK4_KEY only to httpbin.org, in the header api_key? [y/N]' in out, out)
code, out = term(['ASK4_KEY', VAL, 'httpbin.org'], 'n')
check('...also when you repeat the site', 'in the header api_key? [y/N]' in out and code != 0, out)
s.run('NEW_KEY2', 'httpbin.org')
code, out = term(['NEW_KEY2', VAL, 'postman-echo.com'], None)
check('naming the site yourself needs no question', code == 0 and '[y/N]' not in out and 'postman-echo.com' in out, (code, out))
code, out, err = s.run('ASK2_KEY', 'httpbin.org'); code, out, err = s.run('ASK2_KEY', VAL)
check('no terminal (a script or agent): no question, as before', code == 0 and 'httpbin.org' in out, out + err)

# A real bash keeps its history in memory and writes it all when it closes:
# the value must be gone from the file after that too.
import os, threading
bash = r'C:\Program Files\Git\bin\bash.exe'
if os.path.exists(bash):
    BVAL = 'bash-dummy-value-5'
    hist.write_text('ls\n')
    p = PtyProcess.spawn([bash, '--norc', '-i'], env=dict(
        env, HOME=str(fake), HISTFILE=str(hist).replace('\\', '/'), PATH=os.path.dirname(E2E) + ';' + env.get('PATH', os.environ['PATH'])))
    got = []
    def read():
        while True:
            try: got.append(p.read(4096))
            except EOFError: return
    threading.Thread(target=read, daemon=True).start()
    text = lambda: ''.join(got)
    s.wait(lambda: '$' in text(), 20)
    p.write(f"smk BASH_KEY '{BVAL}' httpbin.org\r")
    check('bash: added', s.wait(lambda: 'Added BASH_KEY' in text(), 20), text())
    check('...and the message says the window still shows it', s.wait(lambda: 'This window still shows it' in text().replace('\r\n', ' '), 5), text())
    p.write('echo kept-line\r'); time.sleep(0.5); p.write('exit\r')
    check('bash wrote its history when it closed', s.wait(lambda: 'kept-line' in hist.read_text(errors='replace'), 15), hist.read_text())
    check('...and the value is taken out of it again', s.wait(lambda: BVAL not in hist.read_text(errors='replace'), 10) and 'kept-line' in hist.read_text(), hist.read_text())

# ---- smk set NAME: the value pasted in the terminal, never shown ----
def pasted(args, answers):
    """Run smk in a real terminal; answer each prompt (y/N, then the value) in turn."""
    p = PtyProcess.spawn([E2E, *args], env=env)
    out, t0 = '', time.time()
    for want, line in answers:
        while time.time() - t0 < 20 and want not in out:
            try: out += p.read(4096)
            except EOFError: break
        p.write(line + '\r\n')
    t0 = time.time()
    while p.isalive() and time.time() - t0 < 20:
        try: out += p.read(4096)
        except EOFError: break
    while True:
        try: out += p.read(4096)
        except EOFError: break
    return p.exitstatus, plain(out)
PV = 'paste-dummy-value-4'
code, out = pasted(['set', 'PASTE_KEY', '-', 'httpbin.org'], [('Paste the value', PV)])
check('smk set NAME - "site" in a terminal asks for the value and adds it', code == 0 and 'Added PASTE_KEY' in out
      and keys_now().get('PASTE_KEY', {}).get('pending') is False, (code, out))
check('...and never shows it', PV not in out, out)
check('...and says nothing about history or closing the window', 'history' not in out and 'still shows it' not in out, out)
s.run('reserve', 'PASTE2_KEY', 'httpbin.org')
code, out = pasted(['set', 'PASTE2_KEY'], [('[y/N]', 'y'), ('Paste the value', PV)])
check('smk set NAME with a reserved site: shows the site, asks y/N, then for the value', code == 0
      and 'Send PASTE2_KEY only to httpbin.org? [y/N]' in out and 'Added PASTE2_KEY' in out and PV not in out, (code, out))
s.run('reserve', 'PASTE3_KEY', 'httpbin.org')
code, out = pasted(['set', 'PASTE3_KEY'], [('[y/N]', 'n')])
check('...answering n asks for nothing more and saves nothing', code != 0 and 'Paste the value' not in out
      and keys_now().get('PASTE3_KEY', {}).get('pending') is True, (code, out))
LONG = 'L' * 3000
code, out = pasted(['set', 'LONG_KEY', '-', 'httpbin.org'], [('Paste the value', LONG)])
check('a 3000-character value pastes whole', code == 0 and 'Added LONG_KEY' in out and LONG not in out, (code, out[-300:]))
p = subprocess.run([PY, CLIENT, 'echo', 'httpbin.org', 'LONG_KEY'], env=s.proxy_env(), capture_output=True, text=True, timeout=60)
got = json.loads(p.stdout or '{}').get('auth') or ''
check('...all 3000 characters reach the site (masked in the echo)', got == 'Bearer ' + '*' * 3000, (len(got), p.stderr[-300:]))
code, o, e = s.run('set', 'PIPE_KEY', '-', 'httpbin.org', input='piped-dummy-value-5\n')
check('run by a program, smk set NAME - reads stdin, asks nothing', code == 0 and 'Paste' not in o + e
      and keys_now().get('PIPE_KEY', {}).get('pending') is False, (code, o, e))
code, o, e = s.run('set', 'PIPE2_KEY', 'httpbin.org', input='')
check('run by a program with a site only, nothing is asked', 'Paste' not in o + e, (code, o, e))
sys.exit(0 if summary() else 1)
