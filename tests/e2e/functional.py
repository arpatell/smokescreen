"""Everything a user and a program do with smk, end to end (test build)."""
import json, subprocess, sys, time
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *

PASSPHRASE = 'correct-horse-9'
VALUES = {'BEARER_KEY': 'bk-real-dummy-4417', 'PASS': 'hunter2-dummy-91', 'PQ_KEY': 'pq-real-dummy-3302'}

s = Smk(E2E, 'func', 47921, capture=True, extra={'SMK_E2E_REVEAL_FOR': '8', 'SMK_E2E_COOLDOWN': '6'})


def client(*args, env=None):
    p = subprocess.run([PY, CLIENT, *args], env=env or s.proxy_env(), capture_output=True, text=True, timeout=180)
    try:
        return json.loads(p.stdout)
    except ValueError:
        return {'error': p.stdout + p.stderr}


def layout(h):
    lw, lh = client_size(h)
    return lw, lh, lw - 386  # width, height, x of the row action buttons


def row_y(i):
    return 148 + i * 48


def no_values(text):
    return not any(v in text for v in VALUES.values())


import atexit
atexit.register(lambda: s.kill())

# ---- 1. first run -------------------------------------------------------
code, out, err = s.run('list')
check('list with no vault says no keys', code == 0 and 'No keys yet' in out, out + err)
code, out, err = s.run('BEARER_KEY', VALUES['BEARER_KEY'], 'httpbin.org')
check('adding before a vault exists opens setup and fails', code != 0 and 'passphrase' in err, err)
h = s.hwnd()
check('setup window opened', h)
check('setup screen shown', 'NEW VAULT' in ocr(h, 'f-setup'))

post_text(h, 'short\tshort\n')
check('passphrase under 8 characters refused', 'LEAST 8' in ocr(h, 'f-short') and not s.status()['vault'])
post_text(h, '\tpassword123\tpassword123\n')
check('common passphrase refused', 'COMMON' in ocr(h, 'f-common') and not s.status()['vault'])
post_text(h, '\tplum-otter-1\tplum-otter-2\n')
check('mismatched passphrases refused', 'DIFFER' in ocr(h, 'f-differ') and not s.status()['vault'])
post_text(h, f'\t{PASSPHRASE}\t{PASSPHRASE}\n')
time.sleep(1)
st = s.status()
check('vault created and unlocked from the window', st['vault'] and st['unlocked'], st)

# ---- 2. adding keys from the CLI ----------------------------------------
code, out, err = s.run('BEARER_KEY', VALUES['BEARER_KEY'], 'httpbin.org')
check('add with value argument', code == 0 and 'Added BEARER_KEY' in out, out + err)
code, out, err = s.run('PASS', '-', 'httpbin.org', input=VALUES['PASS'] + '\n')
check('add with value piped in', code == 0 and 'Added PASS' in out, out + err)
code, out, err = s.run('PQ_KEY', VALUES['PQ_KEY'], 'pq.cloudflareresearch.com')
check('add a third key', code == 0, out + err)
code, out, err = s.run('NOSITE_KEY', 'ns-dummy-value')
check('unknown name without a site is refused', code != 0 and 'needs a site' in err and 'NOSITE_KEY' not in s.run('list')[1], out + err)
code, out, err = s.run('NOVALUE_KEY')
check('a name with no value is refused, nothing added', code != 0 and 'NOVALUE_KEY' not in s.run('list')[1], out + err)
code, out, err = s.run('OPENAI_API_KEY', 'sk-dummy-openai')
check('well-known name gets its site automatically', code == 0 and 'api.openai.com' in out, out + err)
code, out, err = s.run('BEARER_KEY', 'something-else')
check('existing key cannot be replaced from the CLI', code != 0 and 'rotate' in err, err)
code, out, err = s.run('bearer_key', 'x', 'httpbin.org')
check('name differing only in case refused', code != 0 and 'case' in err, err)
for bad in ['PATH', 'HTTPS_PROXY', 'path', 'SMOKESCREEN_HOME', 'NODE_OPTIONS']:
    code, out, err = s.run(bad, 'x')
    check(f'system name {bad} refused', code != 0 and 'system' in err, err)
for wild in ['*.github.io', '*.co.uk', '*.vercel.app']:
    code, out, err = s.run('WILD_KEY', 'wild-dummy-value', wild)
    check(f'wildcard over a public suffix refused ({wild})', code != 0 and 'anybody' in err and 'WILD_KEY' not in s.run('list')[1], out + err)
code, out, err = s.run('EVIL_KEY', 'x-dummy-evil', 'https://evil.example/path')
check('site given as a URL is reduced to its host', code == 0 and 'evil.example' in out, out + err)
code, out, err = s.run('BAD_SITE', 'x', 'not a host!')
check('bad site refused', code != 0, out + err)

# ---- 2b. site now, value later (an agent sets the site, you add the value)
VALUES['LATER_KEY'] = 'later-dummy-value-5'
code, out, err = s.run('LATER_KEY', 'httpbin.org')
check('site-only: a key is set up with just its site', code == 0 and 'httpbin.org' in out and 'smk set LATER_KEY' in out, out + err)
lst = {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
check('site-only: list shows it waiting for its value', lst.get('LATER_KEY', {}).get('pending') is True and lst['LATER_KEY']['sites'] == ['httpbin.org'], lst.get('LATER_KEY'))
check('site-only: list (text) says NO VALUE', 'NO VALUE' in [l for l in s.run('list')[1].splitlines() if l.startswith('LATER_KEY')][0])
check('site-only: programs already see its placeholder', json.loads((s.home / 'env.json').read_text()).get('LATER_KEY') == 'smk:LATER_KEY')
r = client('echo', 'httpbin.org', 'LATER_KEY')
check('site-only: with no value yet, nothing is swapped in', r.get('auth') == 'Bearer smk:LATER_KEY', r)
code, out, err = s.run('LATER_KEY', 'postman-echo.com')
check('site-only: its site can be set again while it has no value', code == 0 and 'postman-echo.com' in out, out + err)
s.run('LATER_KEY', 'httpbin.org')
code, out, err = s.run('LATER_KEY', VALUES['LATER_KEY'])
check('value-only: fills in the key, keeping its site', code == 0 and 'sent only to httpbin.org' in out, out + err)
check('value-only: the value is not printed', VALUES['LATER_KEY'] not in out + err)
lst = {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
check('value-only: no longer waiting', not lst['LATER_KEY'].get('pending') and lst['LATER_KEY']['sites'] == ['httpbin.org'], lst['LATER_KEY'])
r = client('echo', 'httpbin.org', 'LATER_KEY')
check('value-only: the real key now reaches its site (echo masked)', r.get('auth') == 'Bearer ' + '*' * len(VALUES['LATER_KEY']), r)
code, out, err = s.run('LATER_KEY', 'another-dummy-value')
check('value-only: a key with a value is never replaced from the CLI', code != 0 and 'rotate' in err, out + err)
code, out, err = s.run('LATER_KEY', 'evil-site.com')
check('site-only: the site of a key with a value cannot be changed from the CLI', code != 0 and 'smk sites' in err, out + err)
lst = {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
check('...and its site is unchanged', lst['LATER_KEY']['sites'] == ['httpbin.org'], lst['LATER_KEY'])
code, out, err = s.run('NOSITE_KEY', 'nosite-dummy-value')
check('value-only for a name with no site set up says how to set one', code != 0 and 'smk NOSITE_KEY "api.example.com"' in err and 'NOSITE_KEY' not in s.run('list')[1], out + err)
code, out, err = s.run('JWT_KEY', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpM', 'httpbin.org')
check('a dotted value (a JWT) is taken as a value, not a site', code == 0 and 'sent only to httpbin.org' in out, out + err)
VALUES['JWT_KEY'] = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpM'

# ---- 3. what an agent can see -------------------------------------------
code, out, err = s.run('list')
check('list shows names and sites', code == 0 and 'BEARER_KEY' in out and 'httpbin.org' in out, out)
check('list shows no values', no_values(out + err))
code, out, err = s.run('list', '--json')
keys = json.loads(out)
check('list --json parses', {k['name'] for k in keys} >= {'BEARER_KEY', 'PASS', 'PQ_KEY'})
check('list --json shows no values', no_values(out))
for cmd in ['get', 'show', 'cat', 'print', 'value', 'export', 'env', 'run']:
    code, out, err = s.run(cmd, 'BEARER_KEY')
    check(f'`smk {cmd}` refuses to print values', code != 0 and no_values(out + err) and 'never prints' in err, err)
files = {p.name: p.read_bytes() for p in s.home.iterdir() if p.is_file()}
check('no file in the smk folder contains a value', all(no_values(b.decode('latin-1')) for b in files.values()), list(files))
check('no file contains the passphrase', all(PASSPHRASE.encode() not in b for b in files.values()))
envj = json.loads((s.home / 'env.json').read_text())
check('global variables are placeholders', envj.get('BEARER_KEY') == 'smk:BEARER_KEY' and envj.get('PASS') == 'smk:PASS', envj)
check('global variables include the proxy', envj.get('HTTPS_PROXY') == 'http://127.0.0.1:47921')
r = client('env', 'BEARER_KEY', 'PASS')
check('a program reading its environment gets only placeholders', r == {'BEARER_KEY': 'smk:BEARER_KEY', 'PASS': 'smk:PASS'}, r)

# ---- 4. programs using keys through the safe -----------------------------
r = client('requests')
check('Basic auth with smk:PASS works (requests)', r.get('basic_status') == 200, r)
hd = {k.lower(): v for k, v in r.get('headers', {}).items()}
check('real key reached httpbin (echo is masked, same length as the real key)', hd.get('authorization') == 'Bearer ' + '*' * len(VALUES['BEARER_KEY']), hd.get('authorization'))
check('echoed key never reaches the program', no_values(r.get('headers_text', '')))
check('key not put into non-credential headers (X-Trace-Note)', hd.get('x-trace-note') == 'smk:BEARER_KEY', hd)
check('site the key is not bound to receives only the placeholder', r.get('unbound_auth') == 'Bearer smk:BEARER_KEY', r.get('unbound_auth'))
check('placeholder in a URL is not replaced', r.get('url_arg') == 'smk:PASS', r.get('url_arg'))
check('placeholder in a body is not replaced', r.get('body') == 'smk:PASS', r.get('body'))
check('plain http:// never gets a key', r.get('plain_http_auth') == 'Bearer smk:BEARER_KEY', r.get('plain_http_auth'))
asks = {k['name']: k['asks'] for k in json.loads(s.run('list', '--json')[1])}
check('...instead the window asks about those two places', asks['BEARER_KEY'] == ['header x-trace-note on httpbin.org'] and asks['PASS'] == ['param k on httpbin.org'], asks)
time.sleep(1.2); answer(h, False); time.sleep(1.2); answer(h, False)
asks = [a for k in json.loads(s.run('list', '--json')[1]) for a in k['asks']]
check('...and DENY closes each question', asks == [], asks)
check('upstream TLS uses post-quantum key exchange', 'kex=X25519MLKEM768' in r.get('pq_trace', []), r.get('pq_trace'))
check('bound site is intercepted by the local CA', r.get('issuer_bound', ['?'])[0] == 'Smokescreen', r.get('issuer_bound'))
check('other sites pass through untouched', r.get('issuer_unbound', ['Smokescreen'])[0] != 'Smokescreen', r.get('issuer_unbound'))
r = client('hardening', VALUES['PASS'])
check('smuggling: an ambiguous request on a keyed connection is refused (connection closed, no reply)', r.get('smuggle_reply') == '', r.get('smuggle_reply'))
check('a compressed reply from a keyed site is refused (502), never passed on unchecked', r.get('gzip_status') == 502 and 'compressed' in r.get('gzip_text', ''), r)
check('base64 echo of a Basic auth key is masked', r.get('basic_echo_found') is False and r.get('basic_echo_masked') is True, r)
check('chunked request body still works through the safe', r.get('chunked_status') == 200 and r.get('chunked_data') == 'part1part2', r)
check('HEAD then GET on one connection still works', r.get('head_status') == 200 and r.get('after_head_status') == 200, r)
check('streamed chunked reply arrives whole', r.get('stream_lines') == 5, r)
cas = sorted(p.name for p in (s.home / 'ca').iterdir())
check('one local CA per domain', 'httpbin.org.pem' in cas and 'cloudflareresearch.com.pem' in cas and 'openai.com.pem' in cas, cas)
dump = subprocess.run(['certutil', '-dump', str(s.home / 'ca' / 'httpbin.org.pem')], capture_output=True, text=True).stdout
check('the CA carries name constraints limiting it to its domain', 'Name Constraints' in dump and 'DNS Name=httpbin.org' in dump and 'Excluded' in dump, dump[-600:])
r = client('httpx')
check('Basic auth works (httpx)', r.get('basic_status') == 200, r)
penv = s.proxy_env()
p = subprocess.run(['node', '-e', "fetch('https://httpbin.org/basic-auth/me/hunter2-dummy-91',{headers:{Authorization:'Basic '+Buffer.from('me:'+process.env.PASS).toString('base64')}}).then(r=>console.log(r.status)).catch(e=>console.log('ERR',String(e.cause||e)))"],
                   env=penv, capture_output=True, text=True, timeout=60)
check('Basic auth works (Node fetch)', p.stdout.strip() == '200', p.stdout + p.stderr)
p = subprocess.run(['curl', '-s', '--cacert', penv['CURL_CA_BUNDLE'], '-o', 'NUL', '-w', '%{http_code}', '-u', 'me:' + penv['PASS'], 'https://httpbin.org/basic-auth/me/hunter2-dummy-91'],
                   env=penv, capture_output=True, text=True, timeout=60)
check('Basic auth works (curl, Windows TLS, given the smk bundle)', p.stdout.strip() == '200', p.stdout + p.stderr)

# ---- 5. the window: reveal, rotate, sites, delete, add --------------------
lw, lh, ax = layout(h)
names = [k['name'] for k in json.loads(s.run('list', '--json')[1])]
i_bearer, i_pass = names.index('BEARER_KEY'), names.index('PASS')
code, out, err = s.run('reveal', 'BEARER_KEY')
check('`smk reveal` prints no value', code == 0 and no_values(out + err), out + err)
time.sleep(0.5)
text = ocr(h, 'f-reveal')
check('reveal shows the value in the window', VALUES['BEARER_KEY'].upper() in text.replace(' ', ''), text[:200])
time.sleep(9)
check('revealed value hides itself after the timeout', VALUES['BEARER_KEY'].upper() not in ocr(h, 'f-hidden').replace(' ', ''))

code, out, err = s.run('rotate', 'PASS')
check('`smk rotate` while unlocked only points at the key', code == 0 and 'ROTATE PASS' in ocr(h, 'f-rotq'))
post_click(h, ax + 130, row_y(i_pass) + 22)          # ROTATE
post_text(h, 'newpass-dummy-77\n')
time.sleep(0.5)
r = client('basic', 'newpass-dummy-77')
check('rotated value is what programs now send', r.get('status') == 200, r)
r = client('basic', 'hunter2-dummy-91')
check('old value no longer sent', r.get('status') == 401, r)
VALUES['PASS2'] = 'newpass-dummy-77'

post_click(h, ax + 211, row_y(i_bearer) + 22)        # SITES
post_text(h, '\b' * 40 + 'postman-echo.com\n')
time.sleep(0.5)
r = client('echo', 'postman-echo.com', 'BEARER_KEY')
check('changing sites in the window moves where the key goes', r.get('auth') == 'Bearer ' + '*' * len(VALUES['BEARER_KEY']), r)
r = client('echo', 'httpbin.org', 'BEARER_KEY')
check('old site no longer gets the key', r.get('auth') == 'Bearer smk:BEARER_KEY', r)

names = [k['name'] for k in json.loads(s.run('list', '--json')[1])]
i_evil = names.index('EVIL_KEY')
post_click(h, ax + 290, row_y(i_evil) + 22)          # DELETE
post_click(h, ax + 102 + 55, row_y(i_evil) + 22)     # CANCEL
check('delete can be cancelled', 'EVIL_KEY' in s.run('list')[1])
post_click(h, ax + 290, row_y(i_evil) + 22)          # DELETE
post_click(h, ax + 220 + 55, row_y(i_evil) + 22)     # CONFIRM
time.sleep(0.3)
check('delete removes the key', 'EVIL_KEY' not in s.run('list')[1], ocr(h, 'f-delete')[:300])
check('deleted key removed from the global variables', 'EVIL_KEY' not in json.loads((s.home / 'env.json').read_text()))

ey = lh - 148
vw = lw - 720
post_click(h, 162, ey + 42)                          # NAME field
post_text(h, 'winkey')
post_click(h, 304 + 60, ey + 42)                     # VALUE field
post_text(h, 'win-dummy-value')
post_click(h, 316 + vw + 120, ey + 42)               # SITES field
post_text(h, 'httpbin.org\n')
time.sleep(0.4)
check('adding a key in the window works', 'winkey' in s.run('list')[1])

# ---- 6. lock, unlock, wrong passphrase, cooldown -------------------------
post_click(h, lw - 32 - 190 - 10 - 190 - 10 - 45, lh - 44)   # LOCK
time.sleep(0.3)
check('LOCK locks only the window: the safe stays ready', s.status()['unlocked'])
text = ocr(h, 'f-viewlock')
check('...the window asks for the passphrase and shows no keys', 'PASSPHRASE' in text and 'REVEAL' not in text, text[:200])
r = client('basic', 'newpass-dummy-77')
check('...and programs still use keys', r.get('status') == 200, r)
for n in range(5):
    post_text(h, f'wrong-pass-{n}\n')
    time.sleep(0.6)
text = ocr(h, 'f-cooldown')
check('5 wrong passphrases start a cooldown', 'WAIT' in text, text[:200])
post_text(h, PASSPHRASE + '\n')
time.sleep(0.8)
check('even the right passphrase is refused during the cooldown', 'REVEAL' not in ocr(h, 'f-cool-right'))
time.sleep(6)
post_text(h, PASSPHRASE + '\n')
time.sleep(1)
check('right passphrase unlocks the window after the cooldown', 'REVEAL' in ocr(h, 'f-after-cool'))

code, out, err = s.run('lock')
check('`smk lock` is not a command and adds nothing', code != 0 and 'lock' not in s.run('list')[1], out + err)
user32.PostMessageW(h, 0x10, 0, 0)   # close the window: ends its session
time.sleep(0.5)
check('closing the window keeps the safe ready', s.status()['unlocked'])
s.run('ui')
time.sleep(0.5)
post_text(h, PASSPHRASE + '\n')
time.sleep(1)
check('unlock again', 'REVEAL' in ocr(h, 'f-unlock-again'))

# ---- 7. change passphrase --------------------------------------------------
post_click(h, lw - 32 - 190 - 10 - 190 - 10 - 90 - 10 - 75, lh - 44)   # PASSPHRASE
post_text(h, 'second-pass-55\tsecond-pass-55\n')
time.sleep(1)
check('passphrase changed', 'CHANGED' in ocr(h, 'f-passwd'))
user32.PostMessageW(h, 0x10, 0, 0)
time.sleep(0.5)
s.run('ui')
time.sleep(0.5)
post_text(h, PASSPHRASE + '\n')
time.sleep(1)
check('old passphrase no longer works', 'REVEAL' not in ocr(h, 'f-oldpass'))
post_text(h, 'second-pass-55\n')
time.sleep(1)
check('new passphrase works', 'REVEAL' in ocr(h, 'f-newpass'))
r = client('basic', 'newpass-dummy-77')
check('keys still work after changing the passphrase', r.get('status') == 200, r)

# ---- 8. stop, kill, restart -----------------------------------------------
code, out, err = s.run('stop')
check('`smk stop` stops the safe', code == 0 and s.status() is None, out + err)
code, out, err = s.run('start')
check('`smk start` starts it again', code == 0 and s.status() is not None, out + err)
check('after a restart the safe is locked', not s.status()['unlocked'])
h = s.hwnd()
time.sleep(0.8)
check('...and its window asks for the passphrase right away', h is not None and 'PROGRAMS CAN USE KEYS' in ocr(h, 'f-login-prompt'))
check('names still listed after restart', 'PASS' in s.run('list')[1])
pid = s.status()['pid']
k = subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, text=True)
check('you (or an agent) can force-kill the safe', k.returncode == 0 and s.wait(lambda: s.status() is None, 5), k.stdout + k.stderr)
code, out, err = s.run('PQ_KEY2', 'pq2-dummy-value', 'example.com')
check('next smk command restarts a killed safe by itself', s.status() is not None, out + err)
check('adding before the first unlock after a restart asks for an unlock', code != 0 and 'unlock' in err, err)
h = s.hwnd()
time.sleep(0.5)
check('...and the window asks for it', 'UNLOCK TO ADD' in ocr(h, 'f-unlock-add'))
post_text(h, 'second-pass-55\n')
time.sleep(1)
code, out, err = s.run('PQ_KEY2', 'pq2-dummy-value', 'example.com')
check('after unlocking, adding works', code == 0, out + err)

# ---- 9. a public key swapped into vault.json -------------------------------
vp = s.home / 'vault.json'
v = json.loads(vp.read_text())
real = v['recipient']
v['recipient'] = real[:-12] + 'qqqqqqqqqqqq'
vp.write_text(json.dumps(v))
code, out, err = s.run('SWAPPED_KEY', 'swapped-dummy-value', 'example.com')
check('a swapped public key in vault.json gets no new key', code != 0 and 'not yours' in err, err)
check('...and nothing was written', 'SWAPPED_KEY' not in vp.read_text())
v['recipient'] = real
vp.write_text(json.dumps(v))

# ---- 10. several sites per key (last: these keys would shift the window's
# rows and bind postman-echo.com for the checks above) -------------------
for label, args in [('commas', ('httpbin.org,postman-echo.com',)),
                    ('commas and spaces', ('postman-echo.com, httpbin.org',))]:
    code, out, err = s.run('MULTI_KEY', *args)
    lst = {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
    check(f'site-only: several sites ({label}) set up the key with no value',
          code == 0 and lst.get('MULTI_KEY', {}).get('pending') is True
          and lst['MULTI_KEY']['sites'] == ['httpbin.org', 'postman-echo.com'], (out + err, lst.get('MULTI_KEY')))
code, out, err = s.run('MISTRAL_API_KEY', 'api.mistral.ai,codestral.mistral.ai')
lst = {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
check('site-only: a well-known name given only sites is not given them as its value',
      code == 0 and lst.get('MISTRAL_API_KEY', {}).get('pending') is True, (out + err, lst.get('MISTRAL_API_KEY')))
VALUES['MULTI2_KEY'] = 'multi-dummy-value-7'
code, out, err = s.run('MULTI2_KEY', VALUES['MULTI2_KEY'], 'httpbin.org,postman-echo.com')
lst = {k['name']: k for k in json.loads(s.run('list', '--json')[1])}
check('a value with several sites keeps them all', code == 0 and lst.get('MULTI2_KEY', {}).get('sites') == ['httpbin.org', 'postman-echo.com'], (out + err, lst.get('MULTI2_KEY')))
for host in ('httpbin.org', 'postman-echo.com'):
    r = client('echo', host, 'MULTI2_KEY')
    check(f'...and the key reaches each of them ({host}, echo masked)', r.get('auth') == 'Bearer ' + '*' * len(VALUES['MULTI2_KEY']), r)

# ---- 11. commands that say which one is meant, --help and --dry-run --------
def keys():
    return {k['name']: k for k in json.loads(s.run('list', '--json')[1])}

before = vp.read_text()
for args, want in [(('reserve', 'DRY_KEY', 'https://mcp.example.com/Mcp'), 'mcp.example.com'),
                   (('DRY_KEY', '*.example.com,api.example.org'), '*.example.com, api.example.org'),
                   (('set', 'DRY_KEY', 'dry-dummy-value', 'api.example.com'), 'api.example.com')]:
    code, out, err = s.run(*args, '--dry-run')
    check(f'--dry-run shows the outcome ({args[0]})', code == 0 and out.startswith('Would') and want in out and 'dry-dummy' not in out, out + err)
code, out, err = s.run('reserve', 'BEARER_KEY', 'example.com', '--dry-run')
check('--dry-run reports what would be refused', code != 0 and 'needs your approval' in err, out + err)
check('--dry-run changed nothing', vp.read_text() == before)
for cmd in ['reserve', 'set', 'list', 'import', 'reveal', 'rotate', 'sites', 'rm', 'ui', 'status', 'start', 'stop', 'agents', 'uninstall']:
    code, out, err = s.run(cmd, '--help')
    check(f'`smk {cmd} --help` explains it and does nothing', code == 0 and out.startswith('smk ') and cmd in out.splitlines()[0] and s.status() is not None, out + err)
check('...nothing changed', vp.read_text() == before)
code, out, err = s.run('reserve', 'RES_KEY', 'https://httpbin.org/Some/Path')
check('reserve sets up the site only', code == 0 and keys().get('RES_KEY', {}).get('sites') == ['httpbin.org'] and keys()['RES_KEY']['pending'] is True, out + err)
for v_ in ['sk-dummy-not-a-site', 'eyJhbGciOi.eyJzdWIiOi.SflKxwRJSM']:
    code, out, err = s.run('reserve', 'RES2_KEY', v_)
    check('reserve refuses a value, without repeating or storing it', code != 0 and v_ not in out + err and v_.lower() not in vp.read_text().lower() and 'RES2_KEY' not in keys(), out + err)
VALUES['RES_KEY'] = 'dummy-value.example.com'   # looks like a site
code, out, err = s.run('set', 'RES_KEY', VALUES['RES_KEY'])
check('set takes the value as a value even if it looks like a site', code == 0 and keys()['RES_KEY']['pending'] is False and keys()['RES_KEY']['sites'] == ['httpbin.org'], out + err)
code, out, err = s.run('SHORT_KEY', '1', 'httpbin.org')
check('a short value is saved, and says programs cannot use it', code == 0 and "can't use it" in out and keys().get('SHORT_KEY', {}).get('pending') is False, out + err)
r = client('echo', 'httpbin.org', 'SHORT_KEY')
check('...it is never sent, and does not garble replies', r.get('auth') == 'Bearer smk:SHORT_KEY', r)
lst = keys()
for args in [('TWO_KEY', 'hi.com', 'bruh.com'), ('reserve', 'TWO_KEY', 'hi.com', 'bruh.com')]:
    code, out, err = s.run(*args)
    check(f'two sites in two arguments are refused, pointing to commas ({len(args)} arguments)', code != 0 and '"hi.com,bruh.com"' in err and keys() == lst, out + err)
for label, args in [('the site first', ('httpbin.org,postman-echo.com', 'order-dummy-value')), ('a JWT as the value', ('httpbin.org', 'eyJhbGciOi.eyJzdWIiOi.SflKxwRJSM'))]:
    code, out, err = s.run('ORDER_KEY' + str(len(label)), *args)
    k = keys().get('ORDER_KEY' + str(len(label)), {})
    check(f'value and site work in either order ({label})', code == 0 and k.get('pending') is False and k.get('sites') == args[0].split(','), (out + err, k))
lst = keys()
for args in [('api.corp.internal', 'eyJhbGciOi.eyJzdWIiOi.SflKxwRJSM'), ('httpbin.org', 'abc.def-dummy'), ('one-dummy-value', 'httpbin.org', 'postman-echo.com')]:
    code, out, err = s.run('UNCLEAR_KEY', *args)
    check(f'unclear or too many arguments save nothing and repeat no value ({args[0]})', code != 0 and keys() == lst and args[1] not in out + err, out + err)
code, out, err = s.run('set', 'RES_KEY', 'another-dummy-value')
check('set cannot replace a value', code != 0 and 'rotate' in err, out + err)

# smk agents: a note in the global rules of the agents that are here (in a
# throwaway home), and only there.
ahome = SCR / 't' / 'func-agents'
import shutil; shutil.rmtree(ahome, ignore_errors=True)
(ahome / '.claude').mkdir(parents=True); (ahome / '.codex').mkdir()
rules = ahome / '.claude' / 'CLAUDE.md'; mine = b'# Mine\r\n\r\nBe brief.\r\n'; rules.write_bytes(mine)
genv = {k: v for k, v in s.env.items() if k.upper() not in ('CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'COPILOT_HOME')}
genv['USERPROFILE'] = str(ahome)
code, out, err = s.run('agents', '--dry-run', env=genv)
check('smk agents --dry-run shows the note, changes nothing', code == 0 and 'smk reserve NAME' in out and rules.read_bytes() == mine and not (ahome / '.codex' / 'AGENTS.md').exists(), out + err)
code, out, err = s.run('agents', env=genv)
both = [rules.read_text(encoding='utf-8'), (ahome / '.codex' / 'AGENTS.md').read_text(encoding='utf-8')]
check('smk agents adds the note, with where smk is', code == 0 and all('smk list' in t and str(E2E) in t for t in both) and rules.read_bytes().startswith(mine), out + err)
check('...and makes no folder for an agent that is not here', not (ahome / '.gemini').exists() and not (ahome / '.copilot').exists(), out)
first = rules.read_bytes()
code, out, err = s.run('agents', env=genv)
check('...running it again changes nothing', code == 0 and 'already knows' in out and rules.read_bytes() == first, out + err)
code, out, err = s.run('agents', '--remove', env=genv)
check('smk agents --remove leaves your rules as they were', code == 0 and rules.read_bytes() == mine, out + err)

# A sandboxed agent can reach the safe but not the smk folder: the terminal
# commands get everything from the safe. (Here: a folder with no vault in it.)
away = SCR / 't' / 'func-away'; away.mkdir(exist_ok=True)
aenv = dict(s.env, SMOKESCREEN_HOME=str(away))
code, out, err = s.run('list', env=aenv)
check('list works without reading the vault file', code == 0 and 'BEARER_KEY' in out, out + err)
code, out, err = s.run('reserve', 'AWAY_KEY', 'example.com', env=aenv)
check('reserve works without reading the vault file', code == 0 and 'AWAY_KEY' in keys(), out + err)
code, out, err = s.run('status', env=aenv)
check('status counts the keys without reading the vault file', f'{len(keys())} keys' in out, out + err)
denied = away / 'vault.json'; denied.write_text('{}')
me = subprocess.run(['whoami'], capture_output=True, text=True).stdout.strip()
subprocess.run(['icacls', str(denied), '/deny', f'{me}:(R)'], capture_output=True)
code, out, err = s.run('list', env=dict(aenv, SMOKESCREEN_PORT='47999'))
subprocess.run(['icacls', str(denied), '/remove:d', me], capture_output=True)
check('with neither the safe nor the file, list says what to allow', code != 0 and 'sandbox' in err and '127.0.0.1:47999' in err, out + err)

s.kill()
ok = summary()
sys.exit(0 if ok else 1)
