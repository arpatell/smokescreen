"""Certificates pop-up (rows, no cut-offs), RENEW ALL, and automatic renewal."""
import sys, time, json, subprocess
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
s = Smk(E2E, 'certpop', 47985, capture=True, extra={'SMK_E2E_RENEW_AFTER': '20'})
import atexit; atexit.register(lambda: s.kill())
def unlock(first):
    hh = s.hwnd(timeout=15); time.sleep(1.5)
    for _ in range(3):
        post_text(hh, 'correct-horse-9\tcorrect-horse-9\n' if first else 'correct-horse-9\n')
        if s.wait(lambda: (s.status() or {}).get('unlocked'), 5): return hh
s.run('ui'); h = unlock(True)
check('unlocked', h)
sites = [('HELIUS_API_KEY', 'mainnet.helius-rpc.com'), ('OPENAI_API_KEY', 'api.openai.com'),
         ('ANTHROPIC_API_KEY', 'api.anthropic.com'), ('STRIPE_SECRET_KEY', 'api.stripe.com'),
         ('GITHUB_TOKEN', 'api.github.com'), ('GEMINI_API_KEY', 'generativelanguage.googleapis.com'),
         ('A_KEY', 'httpbin.org'), ('GROQ_API_KEY', 'api.groq.com'), ('MISTRAL_API_KEY', 'api.mistral.ai'),
         ('DEEPSEEK_API_KEY', 'api.deepseek.com'), ('XAI_API_KEY', 'api.x.ai')]
for name, site in sites:
    s.run(name, 'dummy-value-' + name.lower(), site); time.sleep(0.3)
lw, lh = client_size(h)
open_xy = (lw - 424 + 120, 60)
mw = min(lw - 96, 820); mx = (lw - mw) / 2; my = 56; mh = lh - 112
renew_xy, row = cert_popup_xy(h)
post_click(h, *open_xy); time.sleep(1)
screenshot(h, SCR / 't' / 'pop-several.png')
txt = ocr(h, 'pop-several')
check('the pop-up lists the certificates in rows', all(w in txt for w in ['DOMAIN', 'MADE', 'RENEWS', 'HELIUS-RPC.COM', 'GENERATIVELANGUAGE.GOOGLEAPIS.COM']) and txt.count('RENEW') >= 8, txt[:400])
check('...nothing cut off', '...' not in txt, txt[:400])
check('11 certificates: not all fit, so the list scrolls', 'X.AI' not in txt, txt[:400])
post_wheel(h, -10); time.sleep(0.8)
screenshot(h, SCR / 't' / 'pop-scrolled.png')
txt2 = ocr(h, 'pop-scrolled')
check('...scrolling the mouse wheel shows the rest', 'MISTRAL' in txt2 and 'DEEPSEEK.COM' in txt2 and 'HELIUS' not in txt2, txt2[:400])
post_wheel(h, 5); time.sleep(0.5)
env = s.proxy_env()
def echo():
    p = subprocess.run([PY, CLIENT, 'echo', 'httpbin.org', 'A_KEY'], env=env, capture_output=True, text=True, timeout=60)
    return json.loads(p.stdout or '{}').get('auth')
post_click(h, *renew_xy); time.sleep(1.5)
screenshot(h, SCR / 't' / 'pop-renewed.png')
cas = sorted(p.name for p in (s.home / 'ca').iterdir())
check('RENEW ALL keeps one certificate per domain', len(cas) == 11, cas)
check('...and the pop-up stays open, showing it', 'CERTIFICATES RENEWED' in ocr(h, 'pop-renewed'))
check('keys still work after RENEW ALL', echo() == 'Bearer ' + '*' * len('dummy-value-a_key'))
dump = subprocess.run(['certutil', '-dump', str(s.home / 'ca' / cas[0])], capture_output=True, text=True).stdout
na = [l for l in dump.splitlines() if 'NotAfter' in l]
check('the certificate is valid for about 13 months (renewed at 6)', na and ('2028' in na[0] or '2027' in na[0]), na)
before = {n: (s.home / 'ca' / n).read_text() for n in cas}
# Automatic renewal: due after 20 s in this test build; it happens at the next unlock.
time.sleep(21)
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start')
h = unlock(False)
time.sleep(1)
cas2 = sorted(p.name for p in (s.home / 'ca').iterdir())
after = {n: (s.home / 'ca' / n).read_text() for n in cas2}
check('certificates past their renewal date are renewed automatically at unlock, each on its own', cas2 == cas and all(after[n] != before[n] for n in cas), cas2)
check('...with nothing to approve, and keys still work', echo() == 'Bearer ' + '*' * len('dummy-value-a_key'))
# Not due yet: unlocking again keeps it.
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start'); h = unlock(False); time.sleep(1)
check('certificates not yet due are kept', all((s.home / 'ca' / n).read_text() == after[n] for n in cas2))
sys.exit(0 if summary() else 1)
