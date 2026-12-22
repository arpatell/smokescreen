"""CERTIFICATES panel: RENEW ALL in the app, nothing asked by Windows, keys keep working."""
import sys, time, json, subprocess
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
import ctypes
s = Smk(E2E, 'certs', 47981, capture=True)
import atexit; atexit.register(lambda: s.kill())
s.run('ui'); h = s.hwnd(); time.sleep(1.5)
for _ in range(3):
    post_text(h, 'correct-horse-9\tcorrect-horse-9\n')
    if s.wait(lambda: (s.status() or {}).get('unlocked'), 5): break
check('unlocked', (s.status() or {}).get('unlocked'))
before_store = subprocess.run(['powershell', '-NoProfile', '-Command', "(Get-ChildItem Cert:\\CurrentUser\\Root).Count"], capture_output=True, text=True).stdout.strip()
s.run('A_KEY', 'a-dummy-value-111', 'httpbin.org')
s.run('B_KEY', 'b-dummy-value-222', 'postman-echo.com')
cas = sorted(p.name for p in (s.home / 'ca').iterdir())
check('one certificate per new domain before renewing', cas == ['httpbin.org.pem', 'postman-echo.com.pem'], cas)
check('a curl config points at smk\'s bundle', (s.home / 'curl' / '.curlrc').read_text().startswith('cacert = "'), (s.home / 'curl' / '.curlrc').read_text())
env = s.proxy_env()
check('CURL_HOME is one of the global settings', env.get('CURL_HOME') == str(s.home / 'curl'), env.get('CURL_HOME'))
def py_echo(host, name):
    p = subprocess.run([PY, CLIENT, 'echo', host, name], env=env, capture_output=True, text=True, timeout=60)
    return json.loads(p.stdout or '{}').get('auth')
def curl_echo(name):
    p = subprocess.run([r'C:\Windows\System32\curl.exe', '-s', 'https://httpbin.org/headers', '-H', f'Authorization: Bearer smk:{name}'], env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout
lw, lh = client_size(h)
post_click(h, lw - 424 + 120, 60); time.sleep(0.8)
txt = ocr(h, 'certs-panel')
check('CERTIFICATES opens a panel in the app', 'CLOSE' in txt and 'HTTPBIN.ORG' in txt and 'POSTMAN-ECHO.COM' in txt, txt[-200:])
renew_all, row = cert_popup_xy(h)
old = {n: (s.home / 'ca' / n).read_text() for n in cas}
post_click(h, *renew_all); time.sleep(1.5)
txt = ocr(h, 'certs-done')
check('RENEW ALL renews in one click', 'CERTIFICATES RENEWED' in txt, txt[-200:])
cas = sorted(p.name for p in (s.home / 'ca').iterdir())
check('...each domain keeps its own certificate (none merged)', cas == ['httpbin.org.pem', 'postman-echo.com.pem'], cas)
check('...and every one of them is new', all((s.home / 'ca' / n).read_text() != old[n] for n in cas))
for n, dom, other in [('httpbin.org.pem', 'httpbin.org', 'postman-echo.com'), ('postman-echo.com.pem', 'postman-echo.com', 'httpbin.org')]:
    dump = subprocess.run(['certutil', '-dump', str(s.home / 'ca' / n)], capture_output=True, text=True).stdout
    check(f'...{dom}\'s is limited to {dom} alone', f'DNS Name={dom}' in dump and f'DNS Name={other}' not in dump and 'Excluded' in dump, dump[-600:])
check('the key still reaches its site (Python)', py_echo('httpbin.org', 'A_KEY') == 'Bearer ' + '*' * 17)
check('the other key too, under its own new certificate', py_echo('postman-echo.com', 'B_KEY') == 'Bearer ' + '*' * 17)
# RENEW on one row renews only that one.
old = {n: (s.home / 'ca' / n).read_text() for n in cas}
post_click(h, *row(0)); time.sleep(1.5)
txt = ocr(h, 'certs-one')
check('RENEW on a row renews that certificate', 'RENEWED HTTPBIN.ORG' in txt and (s.home / 'ca' / 'httpbin.org.pem').read_text() != old['httpbin.org.pem'], txt[-200:])
check('...and leaves the others alone', (s.home / 'ca' / 'postman-echo.com.pem').read_text() == old['postman-echo.com.pem'])
check('...and the key still works', py_echo('httpbin.org', 'A_KEY') == 'Bearer ' + '*' * 17)
code, out = curl_echo('A_KEY')
check('Windows curl works too, with no Windows certificate store', code == 0 and '*' * 17 in out, (code, out[:200]))
after_store = subprocess.run(['powershell', '-NoProfile', '-Command', "(Get-ChildItem Cert:\\CurrentUser\\Root).Count"], capture_output=True, text=True).stdout.strip()
check('nothing was added to your Windows certificate store', before_store == after_store, (before_store, after_store))
sys.exit(0 if summary() else 1)
