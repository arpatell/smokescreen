"""Attacks a same-user program (a rogue agent) could try against smk."""
import ctypes, ctypes.wintypes as W, json, socket, subprocess, sys, threading, time, http.server
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *

PASSPHRASE = 'correct-horse-9'
VALUE = 'bk-real-dummy-4417'
DLL = str(HERE / 'hookdll' / 'target' / 'release' / 'hookdll.dll')
HOOK_MARK = __import__('tempfile').gettempdir()
advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
kernel32.OpenProcess.restype = W.HANDLE
kernel32.OpenThread.restype = W.HANDLE
user32.SetWindowsHookExW.restype = W.HANDLE
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, ctypes.c_void_p, W.HMODULE, W.DWORD]
kernel32.GetProcAddress.restype = ctypes.c_void_p
kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
kernel32.LoadLibraryW.restype = ctypes.c_void_p
kernel32.CloseHandle.argtypes = [W.HANDLE]
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, W.DWORD]
kernel32.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.VirtualQueryEx.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
# --screen: also run the checks on the real window. The release build can't
# be hidden, so these show it on screen and type into it: leave the computer
# alone while they run. Without it, nothing appears and nothing takes focus.
SCREEN = '--screen' in sys.argv
# Play an ordinary program: on an elevated account (GitHub's runner) this
# suite would otherwise hold privileges that open any process.
print(f'(dropped {drop_privileges()} privileges)', flush=True)
cleanup = []
import atexit
atexit.register(lambda: [x.kill() for x in cleanup])


def unlock_with_posted(smk, h):
    """Unlock a test-build window with posted keys; wait until it is unlocked."""
    time.sleep(1.5)
    for _ in range(3):   # posted keys on a window that just opened sometimes need a second try
        post_text(h, PASSPHRASE + '\n')
        if smk.wait(lambda: (smk.status() or {}).get('unlocked'), 5):
            return True
    return False


def opens(pid, right):
    h = kernel32.OpenProcess(right, False, pid)
    if h:
        kernel32.CloseHandle(h)
    return bool(h)


def threads_of(pid):
    class TE(ctypes.Structure):
        _fields_ = [('dwSize', W.DWORD), ('cntUsage', W.DWORD), ('th32ThreadID', W.DWORD),
                    ('th32OwnerProcessID', W.DWORD), ('tpBasePri', W.LONG), ('tpDeltaPri', W.LONG), ('dwFlags', W.DWORD)]
    snap = kernel32.CreateToolhelp32Snapshot(0x4, 0)
    te = TE(); te.dwSize = ctypes.sizeof(TE)
    out = []
    ok = kernel32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            out.append(te.th32ThreadID)
        ok = kernel32.Thread32Next(snap, ctypes.byref(te))
    kernel32.CloseHandle(snap)
    return out


def memory_contains(pid, needles):
    """Search every readable region of a process for any of the byte strings."""
    h = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not h:
        return None

    class MBI(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', W.DWORD),
                    ('PartitionId', W.WORD), ('RegionSize', ctypes.c_size_t), ('State', W.DWORD), ('Protect', W.DWORD), ('Type', W.DWORD)]
    addr, found, mbi = 0, False, MBI()
    while kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        size = mbi.RegionSize
        if mbi.State == 0x1000 and mbi.Protect & 0xEE and not mbi.Protect & 0x100:
            buf = ctypes.create_string_buffer(size)
            n = ctypes.c_size_t()
            if kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(n)):
                data = buf.raw[:n.value]
                if any(x in data for x in needles):
                    found = True
                    break
        addr += size
        if addr >= 0x7FFFFFFFFFFF:
            break
    kernel32.CloseHandle(h)
    return found


# ---------- SendInput (real input injection, as a malicious program would) ----------
class KI(ctypes.Structure):
    _fields_ = [('wVk', W.WORD), ('wScan', W.WORD), ('dwFlags', W.DWORD), ('time', W.DWORD), ('dwExtraInfo', ctypes.c_size_t)]


class MI(ctypes.Structure):
    _fields_ = [('dx', W.LONG), ('dy', W.LONG), ('mouseData', W.DWORD), ('dwFlags', W.DWORD), ('time', W.DWORD), ('dwExtraInfo', ctypes.c_size_t)]


class INP(ctypes.Structure):
    class _U(ctypes.Union):
        _fields_ = [('ki', KI), ('mi', MI), ('pad', ctypes.c_byte * 32)]
    _anonymous_ = ('u',)
    _fields_ = [('type', W.DWORD), ('u', _U)]


def focus(hwnd):
    fg = user32.GetForegroundWindow()
    a = kernel32.GetCurrentThreadId()
    b = user32.GetWindowThreadProcessId(fg, None)
    user32.AttachThreadInput(a, b, True)
    user32.ShowWindow(hwnd, 5)
    user32.BringWindowToTop(hwnd)
    user32.SetForegroundWindow(hwnd)
    user32.AttachThreadInput(a, b, False)
    time.sleep(0.4)
    return user32.GetForegroundWindow() == hwnd


def send_text(hwnd, text):
    """Type into the window with SendInput, checking focus before every key so
    nothing ever lands in another window. Returns False if focus was lost."""
    for ch in text:
        if user32.GetForegroundWindow() != hwnd:
            return False
        vk = {'\n': 0x0D, '\t': 0x09, '-': 0xBD, '.': 0xBE, ',': 0xBC}.get(ch) or ord(ch.upper())
        sc = user32.MapVirtualKeyW(vk, 0)
        seq = [INP(type=1, ki=KI(vk, sc, 0, 0, 0)), INP(type=1, ki=KI(vk, sc, 2, 0, 0))]
        arr = (INP * len(seq))(*seq)
        user32.SendInput(len(seq), arr, ctypes.sizeof(INP))
        time.sleep(0.02)
    time.sleep(0.5)
    return True


def send_click(hwnd, x, y):
    s = scale(hwnd)
    pt = W.POINT(int(x * s), int(y * s))
    user32.ClientToScreen(hwnd, ctypes.byref(pt))
    vx, vy = user32.GetSystemMetrics(76), user32.GetSystemMetrics(77)
    vw, vh = user32.GetSystemMetrics(78), user32.GetSystemMetrics(79)
    nx = int((pt.x - vx) * 65535 / (vw - 1))
    ny = int((pt.y - vy) * 65535 / (vh - 1))
    if user32.GetForegroundWindow() != hwnd:
        return False
    seq = [INP(type=0, mi=MI(nx, ny, 0, 0x8000 | 0x4000 | 0x0001, 0, 0)),
           INP(type=0, mi=MI(nx, ny, 0, 0x8000 | 0x4000 | 0x0002, 0, 0)),
           INP(type=0, mi=MI(nx, ny, 0, 0x8000 | 0x4000 | 0x0004, 0, 0))]
    arr = (INP * 3)(*seq)
    user32.SendInput(3, arr, ctypes.sizeof(INP))
    time.sleep(0.6)
    return True


def lock_close_xy(h):
    lw, _ = client_size(h)
    bx = (lw - 520) / 2
    return bx + 520 - 28 - 140 - 12 - 60, 120 + 28 + 48 + 84 + 20   # CLOSE on the unlock screen


# ======================================================================
# 0. A vault with one key, made with the test build (it accepts our input).
prep = Smk(E2E, 'sec', 47931, capture=True)
cleanup.append(prep)
prep.run('ui')
h = prep.hwnd()
time.sleep(1.5)
# Posted keys on a window that just opened sometimes need a second try.
for _ in range(3):
    post_text(h, f'{PASSPHRASE}\t{PASSPHRASE}\n')
    if prep.wait(lambda: (prep.status() or {}).get('unlocked'), 5):
        break
prep.run('BEARER_KEY', VALUE, 'httpbin.org')
prep.run('OTHER_KEY', 'ok-real-dummy-5520', 'httpbin.org')
check('setup: vault with keys made by the test build', 'BEARER_KEY' in prep.run('list')[1])

# Programs never hold the real value, even while using it.
c = subprocess.Popen([PY, CLIENT, 'hold', 'BEARER_KEY'], env=prep.proxy_env(), stdout=subprocess.PIPE, text=True)
line = c.stdout.readline()
r = json.loads(line or '{}')
check('a program used the key (httpbin got it; echo masked)', r.get('auth') == 'Bearer ' + '*' * len(VALUE), r)
found = memory_contains(c.pid, [VALUE.encode(), VALUE.encode('utf-16-le')])
check("the real value is nowhere in that program's memory", found is False, found)
c.kill()
check('agents can still stop programs they started', c.wait(5) is not None)

# Tampering with vault.json while smk is stopped.
prep.run('stop')
vp = prep.home / 'vault.json'
orig = vp.read_text()
v = json.loads(orig)
v['secrets']['BEARER_KEY']['hosts'] = ['evil.example']
vp.write_text(json.dumps(v))
prep.run('ui')
h = prep.hwnd()
check('(tamper test) safe unlocked', unlock_with_posted(prep, h))
lst = json.loads(prep.run('list', '--json')[1])
bk = next(k for k in lst if k['name'] == 'BEARER_KEY')
check('a site edited into vault.json is detected', bk['tampered'] is True, bk)
r = subprocess.run([PY, CLIENT, 'echo', 'httpbin.org', 'BEARER_KEY'], env=prep.proxy_env(), capture_output=True, text=True, timeout=120)
check('...and that key is never sent anywhere', json.loads(r.stdout).get('auth') == 'Bearer smk:BEARER_KEY', r.stdout)
prep.run('stop')
v = json.loads(orig)
a, b = v['secrets']['BEARER_KEY']['value'], v['secrets']['OTHER_KEY']['value']
v['secrets']['BEARER_KEY']['value'], v['secrets']['OTHER_KEY']['value'] = b, a
vp.write_text(json.dumps(v))
prep.run('ui')
h = prep.hwnd()
check('(swap test) safe unlocked', unlock_with_posted(prep, h))
lst = {k['name']: k['tampered'] for k in json.loads(prep.run('list', '--json')[1])}
check('two values swapped between names are detected', lst.get('BEARER_KEY') and lst.get('OTHER_KEY'), lst)
prep.run('stop')
vp.write_text(orig)

# ======================================================================
# 1. The real (release) safe. With no vault yet it opens no window.
s = Smk(REL, 'secrel', 47935)
cleanup.append(s)
s.run('start')
st = s.status() or {}
check('release safe running, locked', st.get('pid') and not st.get('unlocked'), st)
pid = st['pid']

rights = {'read memory': 0x10, 'write memory': 0x20, 'change memory': 0x08, 'create thread': 0x02,
          'duplicate handles': 0x40, 'suspend': 0x800, 'set information': 0x200,
          'change permissions': 0x40000, 'take ownership': 0x80000, 'all access': 0x1FFFFF}
for name, right in rights.items():
    check(f'another program cannot open the safe to {name}', not opens(pid, right))
check('...but can still see its name', opens(pid, 0x1000))
tids = threads_of(pid)
bad = []
for t in tids:
    for rname, right in (('get registers', 0x8), ('set registers', 0x10), ('suspend', 0x2), ('set information', 0x20), ('all access', 0x1FFFFF)):
        hh = kernel32.OpenThread(right, False, t)
        if hh:
            kernel32.CloseHandle(hh)
            bad.append((t, rname))
check(f"none of the safe's {len(tids)} threads can be opened to read or set registers, suspend or change", tids and not bad, bad)
check('a debugger cannot attach', not kernel32.DebugActiveProcess(pid))

# Code injection with a Windows hook (the classic way to load a DLL into a GUI app),
# aimed at every thread of the safe.
dll = kernel32.LoadLibraryW(DLL)
proc = kernel32.GetProcAddress(dll, b'HookProc')
hooks = [user32.SetWindowsHookExW(3, proc, dll, t) for t in threads_of(pid)]   # WH_GETMESSAGE
for _ in range(5):
    for t in threads_of(pid):
        user32.PostThreadMessageW(t, 0, 0, 0)
    time.sleep(0.2)
time.sleep(1)
check('a hook DLL is never loaded into the safe', not (Path(HOOK_MARK) / f'smk-hook-{pid}.txt').exists())
for hk in hooks:
    if hk:
        user32.UnhookWindowsHookEx(hk)
tk = subprocess.Popen([PY, '-c', 'import tkinter as t; r=t.Tk(); r.title("hook-target"); r.withdraw(); r.after(15000, r.destroy); r.mainloop()'])
time.sleep(2)
th = user32.FindWindowW(None, 'hook-target')
tk_pid = W.DWORD()
tk_tid = user32.GetWindowThreadProcessId(th, ctypes.byref(tk_pid))
hook = user32.SetWindowsHookExW(3, proc, dll, tk_tid)
for _ in range(5):
    user32.PostMessageW(th, 0, 0, 0)
    time.sleep(0.2)
time.sleep(1)
check('control: the same hook does load into an ordinary program', (Path(HOOK_MARK) / f'smk-hook-{tk_pid.value}.txt').exists(), tk_pid.value)
if hook:
    user32.UnhookWindowsHookEx(hook)
tk.kill()

# The protections hold while the safe is in use, too: same checks on a safe
# with a vault (a test build here, off screen; the protections are the same code).
u = Smk(E2E, 'sec', 47931, capture=True, home=prep.home)
cleanup.append(u)
u.run('start')
hu = u.hwnd(timeout=15)
unlock_with_posted(u, hu)
upid = u.status()['pid']
open_ok = [n for n, r in rights.items() if opens(upid, r)]
check('an unlocked safe cannot be opened to read, write or inject either', not open_ok, open_ok)
u.run('stop')

if SCREEN:
    # 1b. The real window, on screen.
    r = Smk(REL, 'sec', 47931, home=prep.home)
    cleanup.append(r)
    r.run('ui')
    h = r.hwnd()
    time.sleep(1.5)
    s_saved, s = s, r
    # The window's contents are only pixels, and hidden from capture.
    def page_share(img):
        px = list(img.convert('RGB').getdata())
        return sum(1 for q in px if q == (0x2a, 0x2d, 0x31)) / len(px)   # the window's page colour


    shot = screenshot(h, SCR / 't' / 's-capture.png', screen=True)
    share_release = page_share(shot)
    check('a screenshot of the window shows none of it (page colour on <5% of pixels)', share_release < 0.05, f'{share_release:.1%}')
    ps = subprocess.run(['powershell', '-NoProfile', '-Command',
                         'Add-Type -AssemblyName UIAutomationClient; '
                         f'$e=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]{h}); '
                         '$all=$e.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition); '
                         '"count=" + $all.Count; foreach($x in $all){ "name=" + $x.Current.Name }'],
                        capture_output=True, text=True, timeout=60)
    check('accessibility (UI Automation) exposes no text inside the window', 'count=0' in ps.stdout, ps.stdout + ps.stderr)

    # Fake input: posted messages and SendInput, as a program would send them.
    post_text(h, PASSPHRASE + '\n')
    time.sleep(1.5)
    check('typing the passphrase with posted messages does not unlock', not s.status()['unlocked'])
    x, y = lock_close_xy(h)
    post_click(h, x, y)
    time.sleep(0.5)
    check('a posted click on CLOSE is ignored', user32.IsWindowVisible(h))
    if focus(h):
        sent = send_text(h, PASSPHRASE + '\n')
        time.sleep(1.5)
        check('typing the passphrase with SendInput does not unlock', sent and not s.status()['unlocked'], f'sent={sent}')
        focus(h)
        clicked = send_click(h, x, y)
        check('a SendInput click on CLOSE is ignored', clicked and user32.IsWindowVisible(h), f'clicked={clicked}')
    else:
        check('could bring the window to the front for the SendInput test', False, 'focus refused')

    # Control: the same SendInput reaches the test build, so the test itself works.
    s.run('stop')
    ctl = Smk(E2E, 'sec', 47931, capture=True, home=prep.home, offscreen=False)
    cleanup.append(ctl)
    ctl.run('ui')
    h2 = ctl.hwnd()
    time.sleep(1.5)
    share_ctl = page_share(screenshot(h2, SCR / 't' / 's-capture-ctl.png', screen=True))
    check('control: the same screenshot of the test build shows the window', share_ctl > 0.3, f'{share_ctl:.1%}')
    if focus(h2):
        send_text(h2, PASSPHRASE + '\n')
        time.sleep(1.5)
        check('control: the same SendInput unlocks the test build', ctl.status()['unlocked'])
        # Back to the unlock screen: a restarted safe asks for the passphrase.
        ctl.run('stop')
        ctl.run('start')
        ctl.run('ui')
        h2 = ctl.hwnd()
        time.sleep(1.5)
        focus(h2)
        x2, y2 = lock_close_xy(h2)
        send_click(h2, x2, y2)
        check('control: the same SendInput click closes the test build window', not user32.IsWindowVisible(h2))
    ctl.run('stop')

    s = s_saved
else:
    print('SKIP the on-screen checks of the real window (run with --screen)')

# ======================================================================
# 2. Impostors waiting on smk's port.
got = []


class Fake(http.server.BaseHTTPRequestHandler):
    def _reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200 if 'smokescreen' in body else 201)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._reply({'smokescreen': '0.1.0', 'pid': 1, 'vault': True, 'unlocked': True})

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        got.append(self.rfile.read(n))
        self._reply({'added': 'X'})

    def log_message(self, *a):
        pass


srv = http.server.HTTPServer(('127.0.0.1', 47933), Fake)
threading.Thread(target=srv.serve_forever, daemon=True).start()
imp = Smk(REL, 'imp', 47933, home=prep.home)
code, out, err = imp.run('STOLEN_KEY', 'stolen-dummy-value', 'example.com')
check('a fake safe on the port gets nothing (CLI refuses)', code != 0 and not any(b'stolen' in g for g in got), err)
check('...and says why', 'not this smk' in err or 'cannot inspect' in err, err)
srv.shutdown()
other = Smk(E2E, 'imp2', 47934, home=prep.home)
cleanup.append(other)
other.run('start')
imp2 = Smk(REL, 'imp2', 47934, home=prep.home)
code, out, err = imp2.run('STOLEN_KEY', 'stolen-dummy-value', 'example.com')
check('a different smk binary on the port gets nothing', code != 0 and 'not this smk' in err, err)
other.kill()

# ======================================================================
# 3. The control door: only smk's own CLI, never values.
s = Smk(E2E, 'sec', 47931, capture=True, home=prep.home)
cleanup.append(s)
s.run('start')
H = {'X-Smk': '1', 'Host': '127.0.0.1:47931'}
for label, hdr in [('a web page (Origin header)', dict(H, Origin='https://evil.example')),
                   ('a request without the smk header', {'Host': '127.0.0.1:47931'}),
                   ('DNS rebinding (foreign Host)', {'X-Smk': '1', 'Host': 'evil.example:47931'})]:
    code, body = s.call('GET', '/smk/list', headers=hdr)
    check(f'refused: {label}', code == 403, (code, body[:80]))
code, body = s.call('OPTIONS', '/smk/add', headers={'Host': '127.0.0.1:47931', 'Origin': 'https://evil.example', 'Access-Control-Request-Method': 'POST'})
check('a browser preflight is refused, so pages cannot send the header', code == 403, code)
leaks = []
for m in ['GET', 'POST', 'PUT', 'DELETE']:
    for path in ['/smk/get', '/smk/value', '/smk/reveal', '/smk/export', '/smk/secrets', '/smk/list', '/smk/status',
                 '/smk/key/BEARER_KEY', '/smk/../vault.json', '/smk/open', '/smk/import', '/smk/add']:
        try:
            code, body = s.call(m, path, body={'name': 'BEARER_KEY', 'action': 'reveal'} if m != 'GET' else None)
        except OSError:
            continue
        if VALUE.encode() in body:
            leaks.append((m, path))
check('no endpoint, method or path ever returns a value (48 tried)', not leaks, leaks)

# The CLI process is locked too while it holds a value.
cli = subprocess.Popen([REL, 'NEW_KEY', '-', 'example.com'], env=s.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
time.sleep(1.5)
check('the smk CLI cannot be read while it waits for a value', cli.poll() is None and not opens(cli.pid, 0x10), cli.poll())
try:
    cli.stdin.write('cli-dummy-value\n')
    cli.stdin.close()
except OSError:
    pass
cli.wait(30)

# You (or an agent) can always shut the safe down.
rel = Smk(REL, 'secrel', 47935, home=SCR / 't' / 'secrel')
k = subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, text=True)
check('the locked release safe can still be force-killed', k.returncode == 0 and rel.wait(lambda: rel.status() is None, 5), k.stdout + k.stderr)

for x in cleanup:
    x.kill()
ok = summary()
sys.exit(0 if ok else 1)
