"""A program run with only the global environment smk sets (placeholders +
proxy settings). Prints JSON results of what reached each site."""
import base64, json, os, socket, ssl, subprocess, sys, urllib.parse

mode = sys.argv[1]
out = {}


def env(n):
    return os.environ.get(n, '')


def issuer(host):
    proxy = urllib.parse.urlparse(env('HTTPS_PROXY'))
    s = socket.create_connection((proxy.hostname, proxy.port), timeout=20)
    s.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode())
    resp = s.recv(4096)
    ctx = ssl.create_default_context(cafile=env('SSL_CERT_FILE'))
    t = ctx.wrap_socket(s, server_hostname=host)
    cert = t.getpeercert()
    t.close()
    return dict(x[0] for x in cert['issuer']).get('organizationName', '?'), resp.split(b'\r\n')[0].decode()


if mode == 'env':
    out = {k: env(k) for k in sys.argv[2:]}
elif mode == 'requests':
    import requests
    r = requests.get('https://httpbin.org/basic-auth/me/hunter2-dummy-91', auth=('me', env('PASS')), timeout=30)
    out['basic_status'] = r.status_code
    r = requests.get('https://httpbin.org/headers', timeout=30,
                     headers={'Authorization': 'Bearer ' + env('BEARER_KEY'), 'X-Trace-Note': env('BEARER_KEY')})
    out['headers_text'] = r.text
    out['headers'] = r.json().get('headers', {})
    r = requests.get('https://postman-echo.com/headers', timeout=30, headers={'Authorization': 'Bearer ' + env('BEARER_KEY')})
    out['unbound_auth'] = {k.lower(): v for k, v in r.json().get('headers', {}).items()}.get('authorization')
    r = requests.post('https://httpbin.org/anything?k=' + env('PASS'), data=env('PASS'), timeout=30)
    j = r.json()
    out['url_arg'], out['body'] = j['args'].get('k'), j['data']
    r = requests.get('http://httpbin.org/headers', timeout=30, headers={'Authorization': 'Bearer ' + env('BEARER_KEY')})
    out['plain_http_auth'] = r.json()['headers'].get('Authorization')
    r = requests.get('https://pq.cloudflareresearch.com/cdn-cgi/trace', timeout=30, headers={'Authorization': env('PQ_KEY')})
    out['pq_trace'] = [l for l in r.text.splitlines() if l.startswith(('kex=', 'tls=', 'http='))]
    out['issuer_bound'] = issuer('httpbin.org')
    out['issuer_unbound'] = issuer('postman-echo.com')
elif mode == 'hardening':
    import requests
    proxy = urllib.parse.urlparse(env('HTTPS_PROXY'))
    # Request smuggling: a bare LF hides a header, plus two lengths.
    raw = socket.create_connection((proxy.hostname, proxy.port), timeout=20)
    raw.sendall(b'CONNECT httpbin.org:443 HTTP/1.1\r\nHost: httpbin.org:443\r\n\r\n')
    raw.recv(4096)
    t = ssl.create_default_context(cafile=env('SSL_CERT_FILE')).wrap_socket(raw, server_hostname='httpbin.org')
    t.sendall(b'POST /anything HTTP/1.1\r\nHost: httpbin.org\r\nAuthorization: Bearer ' + env('BEARER_KEY').encode()
              + b'\r\nX-A: b\nContent-Length: 40\r\nContent-Length: 0\r\n\r\n')
    try:
        out['smuggle_reply'] = t.recv(4096).decode('latin-1')
    except (ssl.SSLError, OSError) as e:
        out['smuggle_reply'] = ''
    r = requests.get('https://httpbin.org/gzip', timeout=30, headers={'Authorization': 'Bearer ' + env('BEARER_KEY')})
    out['gzip_status'], out['gzip_text'] = r.status_code, r.text[:200]
    r = requests.get('https://httpbin.org/headers', auth=('me', env('PASS')), timeout=30)
    real = base64.b64encode(b'me:' + sys.argv[2].encode()).decode()
    out['basic_echo_found'] = real in r.text
    out['basic_echo_masked'] = '*' * 8 in r.json()['headers'].get('Authorization', '')
    def gen():
        yield b'part1'
        yield b'part2'
    r = requests.post('https://httpbin.org/anything', data=gen(), timeout=30, headers={'Authorization': 'Bearer ' + env('BEARER_KEY')})
    out['chunked_status'], out['chunked_data'] = r.status_code, r.json().get('data')
    sess = requests.Session()
    sess.headers['Authorization'] = 'Bearer ' + env('BEARER_KEY')
    out['head_status'] = sess.head('https://httpbin.org/get', timeout=30).status_code
    out['after_head_status'] = sess.get('https://httpbin.org/get', timeout=30).status_code
    r = sess.get('https://httpbin.org/stream/5', timeout=30)
    out['stream_lines'] = len([l for l in r.text.splitlines() if l.strip().startswith('{')])
elif mode == 'basic':
    import requests
    r = requests.get('https://httpbin.org/basic-auth/me/' + sys.argv[2], auth=('me', env('PASS')), timeout=30)
    out['status'] = r.status_code
elif mode == 'httpx':
    import httpx
    r = httpx.get('https://httpbin.org/basic-auth/me/hunter2-dummy-91', auth=('me', env('PASS')), timeout=30)
    out['basic_status'] = r.status_code
elif mode == 'echo':
    import requests
    r = requests.get(f'https://{sys.argv[2]}/headers', timeout=30, headers={'Authorization': 'Bearer ' + env(sys.argv[3])})
    out['auth'] = {k.lower(): v for k, v in r.json().get('headers', {}).items()}.get('authorization')
elif mode == 'put':
    # A key in some place: put HOST KEY header|param|path NAME|/PREFIX [again]
    # again: wait for a line on stdin, then repeat on the same connection.
    import requests
    host, key, kind, name = sys.argv[2:6]
    sess = requests.Session()
    def put():
        url, headers = f'https://{host}/' + ('headers' if kind == 'header' else 'anything'), {}
        if kind == 'header': headers[name] = env(key)
        elif kind == 'param': url += f'?{name}={env(key)}'
        else: url = f'https://{host}{name}{env(key)}'
        r = sess.get(url, timeout=30, headers=headers); j = r.json()
        if kind == 'header': return {k.lower(): v for k, v in j['headers'].items()}.get(name.lower())
        return j['args'].get(name) if kind == 'param' else j['url'].split(name)[-1]
    out['got'] = put()
    if sys.argv[6:] == ['again']:
        print(json.dumps(out), flush=True)
        sys.stdin.readline()
        out['got'] = put()
if mode == 'hold':
    # Use a key, then wait so the test can search this process's memory.
    import requests, time
    r = requests.get('https://httpbin.org/headers', timeout=30, headers={'Authorization': 'Bearer ' + env(sys.argv[2])})
    out['auth'] = r.json()['headers'].get('Authorization')
    print(json.dumps(out), flush=True)
    time.sleep(120)
print(json.dumps(out))
