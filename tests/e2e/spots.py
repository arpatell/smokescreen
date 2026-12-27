"""Where in a request a key may go: standard places, places set up with the key, and ones you allow in the window."""
import sys, time, json, subprocess
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
s = Smk(E2E, 'spots', 47973, capture=True)
import atexit; atexit.register(lambda: s.kill())
s.run('ui'); h = s.hwnd(); time.sleep(1.5)
for _ in range(3):
    post_text(h, 'correct-horse-9\tcorrect-horse-9\n')
    if s.wait(lambda: (s.status() or {}).get('unlocked'), 5): break
HV, UV = 'spot-dummy-value-1', '123456:Url-dummy_value-2'

def keys(): return {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
def asks(): return [k + ' ' + a for k, v in keys().items() for a in v['asks']]
def put(*args):
    p = subprocess.run([PY, CLIENT, 'put', *args], env=s.proxy_env(), capture_output=True, text=True, timeout=60)
    return json.loads(p.stdout)['got'] if p.stdout.strip() else p.stderr[-600:]

# ---- set up by an agent, with the place from the API's docs ----
code, out, err = s.run('reserve', 'HEAD_KEY', 'postman-echo.com', '--header', 'Api_Key')
check('reserve takes the header the key goes in', code == 0 and 'postman-echo.com, in the header api_key' in out and keys()['HEAD_KEY']['spots'] == ['header api_key'], out + err)
check('...and tells the agent what smk cannot do, before it asks for the key', "can't put a key in a request's body" in out, out)
code, out, err = s.run('HEAD_KEY', HV)
check('the value keeps that place', code == 0 and 'in the header api_key' in out and keys()['HEAD_KEY']['spots'] == ['header api_key'], out + err)
code, out, err = s.run('URL_KEY', UV, 'https://httpbin.org/anything/bot{key}')
check('a URL with {key} sets the site and the place', code == 0 and keys()['URL_KEY']['sites'] == ['httpbin.org'] and keys()['URL_KEY']['spots'] == ['path /anything/bot{key}'], (out + err, keys().get('URL_KEY')))
for args, why in [(('--header', 'Host'), 'the host header'), (('--header', 'Content-Disposition'), 'a content header'), (('--header',), 'no name')]:
    code, out, err = s.run('reserve', 'BAD_KEY', 'example.com', *args)
    check(f'refused: {why}', code != 0 and 'BAD_KEY' not in keys(), out + err)
code, out, err = s.run('reserve', 'BAD_KEY', 'https://{key}.example.com/')
check("refused: the key in the site's name", code != 0 and 'BAD_KEY' not in keys(), out + err)
check('smk list shows the place', 'postman-echo.com, in the header api_key' in s.run('list')[1], s.run('list')[1])

# ---- the places set up work, with no question ----
got = put('postman-echo.com', 'HEAD_KEY', 'header', 'api_key')
check('the key reaches the site in that header (echo masked)', got == '*' * len(HV), got)
got = put('httpbin.org', 'URL_KEY', 'path', '/anything/bot')
check('the key reaches the site in that path (echo masked)', got == '*' * len(UV), got)
check('...without asking anything', asks() == [], asks())

# ---- anywhere else: not sent, asked ----
got = put('httpbin.org', 'URL_KEY', 'path', '/anything/files/')
check('the file-name trick: the site gets only the placeholder', got == 'smk:URL_KEY', got)
check('...and you are asked about exactly that place', asks() == ['URL_KEY path /anything/files/{key} on httpbin.org'], asks())
code, out, err = s.run('status')
check('smk status tells the agent why it failed', 'Not sent: URL_KEY in the URL as /anything/files/{key} on httpbin.org' in out, out)
txt = ocr(h, 'spot-ask')
check('the pop-up shows the key, the site, the place and both answers', all(w in txt for w in ['NEW PLACE FOR A KEY', 'URL_KEY', 'HTTPBIN.ORG', '/ANYTHING/FILES/', 'DENY', 'ALLOW']), txt)
post_text(h, '\n\t\n')
check('the keyboard cannot answer it', len(asks()) == 1 and len(keys()['URL_KEY']['spots']) == 1)
code, body = s.call('POST', '/smk/answer', {'name': 'URL_KEY', 'allow': True})
check('nor can a program, through the safe', code == 404 and len(asks()) == 1, (code, body))
code, body = s.call('POST', '/smk/declare', {'name': 'URL_KEY', 'hosts': ['httpbin.org'], 'spots': ['path /anything/files/{key}']})
check('nor by setting the key up again', code == 400 and len(keys()['URL_KEY']['spots']) == 1, (code, body))
answer(h, False)
check('DENY closes it', asks() == [] and len(keys()['URL_KEY']['spots']) == 1, asks())
got = put('httpbin.org', 'URL_KEY', 'path', '/anything/files/')
check('...the key still is not sent there, and you are not asked again', got == 'smk:URL_KEY' and asks() == [], (got, asks()))

# ---- ALLOW ----
p = subprocess.Popen([PY, CLIENT, 'put', 'httpbin.org', 'URL_KEY', 'param', 'appid', 'again'], env=s.proxy_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
got = json.loads(p.stdout.readline())['got']
check('a new URL parameter: not sent either', got == 'smk:URL_KEY' and asks() == ['URL_KEY param appid on httpbin.org'], (got, asks()))
time.sleep(1.2); answer(h, True)
check('ALLOW adds exactly that place', keys()['URL_KEY']['spots'] == ['param appid', 'path /anything/bot{key}'] and asks() == [], keys()['URL_KEY'])
got = json.loads(p.communicate('\n', timeout=40)[0].splitlines()[-1])['got']
check('...and the program can send it, even on the connection it already had', got == '*' * len(UV), got)
got = put('postman-echo.com', 'HEAD_KEY', 'header', 'X-Other')
check("another key's place is still its own", got == 'smk:HEAD_KEY', got)
s.wait(asks, 5); time.sleep(0.05)
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start'); h = s.hwnd(timeout=15); time.sleep(1.5)
for _ in range(3):
    post_text(h, 'correct-horse-9\n')
    if s.wait(lambda: (s.status() or {}).get('unlocked'), 5): break
got = put('httpbin.org', 'URL_KEY', 'param', 'appid')
check('allowed places last across restarts', got == '*' * len(UV), got)

# A click right as the pop-up appears was meant for what was there before.
put('postman-echo.com', 'HEAD_KEY', 'header', 'X-Quick')
time.sleep(1.5); answer(h, False)          # close it, then raise the next and click at once
c = subprocess.Popen([PY, CLIENT, 'put', 'postman-echo.com', 'HEAD_KEY', 'header', 'X-Quicker'], env=s.proxy_env(), stdout=subprocess.PIPE)
end = time.time() + 20
while time.time() < end and not json.loads(s.call('GET', '/smk/list')[1])['keys'][0]['asks']: time.sleep(0.02)
answer(h, True)
check('a click in its first second does not count', asks() == ['HEAD_KEY header x-quicker on postman-echo.com'], asks())
c.wait()
sys.exit(0 if summary() else 1)
