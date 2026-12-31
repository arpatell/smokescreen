"""Helpers for driving smk in an isolated home, on a test port."""
import ctypes, ctypes.wintypes as W, json, os, shutil, subprocess, sys, time, http.client
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# Test homes, screenshots and OCR images go here (SMK_TEST_OUT to change it).
SCR = Path(os.environ.get('SMK_TEST_OUT') or REPO / 'target' / 'e2e-out')
(SCR / 't').mkdir(parents=True, exist_ok=True)
# The test build (cargo build --release --features e2e --target-dir target/e2e)
# and the release build (cargo build --release).
E2E = os.environ.get('SMK_E2E_BIN') or str(REPO / 'target' / 'e2e' / 'release' / 'smk.exe')
REL = os.environ.get('SMK_REL_BIN') or str(REPO / 'target' / 'release' / 'smk.exe')
# Tesseract OCR: TESSERACT (the program or its folder), else PATH, else its usual place.
TESS = os.environ.get('TESSERACT') or shutil.which('tesseract') or r'C:\Program Files\Tesseract-OCR'
if os.path.isdir(TESS):
    TESS = os.path.join(TESS, 'tesseract.exe')
# The Python running the tests (needs requests, httpx, pillow, pywinpty) and
# the client program that plays "a program using the global environment".
PY = sys.executable
CLIENT = str(HERE / 'client.py')

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))

RESULTS = []


def check(name, ok, detail=''):
    RESULTS.append((name, bool(ok), detail))
    print(('PASS ' if ok else 'FAIL ') + name + (f'  [{detail}]' if detail and not ok else ''), flush=True)
    return ok


def summary():
    bad = [r for r in RESULTS if not r[1]]
    print(f'\n{len(RESULTS) - len(bad)}/{len(RESULTS)} passed')
    for n, _, d in bad:
        print('  FAILED:', n, d)
    return not bad


class Smk:
    def __init__(self, exe, name, port, capture=False, extra=None, home=None, offscreen=True):
        self.exe = exe
        if home is None:   # a fresh, empty home
            self.home = SCR / 't' / name
            shutil.rmtree(self.home, ignore_errors=True)
            self.home.mkdir(parents=True)
        else:              # share an existing home (and its vault) without touching it
            self.home = Path(home)
        self.port = port
        env = {k: v for k, v in os.environ.items()
               if k.upper() not in ('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'NO_PROXY')}
        env.update(SMOKESCREEN_HOME=str(self.home), SMOKESCREEN_NO_GLOBAL='1',
                   SMOKESCREEN_PORT=str(port), SMK_E2E_WORK_FACTOR='10',
                   SMK_E2E_FRAME=str(self.home / f'frame-{port}.raw'))
        if offscreen:
            env['SMK_E2E_OFFSCREEN'] = '1'
        if capture:
            env['SMK_E2E_ALLOW_CAPTURE'] = '1'
        env.update(extra or {})
        self.env = env

    def run(self, *args, input=None, timeout=60, env=None):
        # A script, not a person: never the console this test may have.
        p = subprocess.run([self.exe, *args], env=env or self.env, input=input,
                           stdin=subprocess.DEVNULL if input is None else None,
                           capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr

    def call(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        h = {'X-Smk': '1', 'Host': f'127.0.0.1:{self.port}', 'Content-Type': 'application/json'} if headers is None else headers
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        return r.status, r.read()

    def status(self):
        try:
            code, body = self.call('GET', '/smk/status')
            return json.loads(body) if code == 200 else None
        except OSError:
            return None

    def wait(self, pred, timeout=10, step=0.1):
        end = time.time() + timeout
        while time.time() < end:
            v = pred()
            if v:
                return v
            time.sleep(step)
        return pred()

    def kill(self):
        st = self.status()
        if st:
            r = subprocess.run(['taskkill', '/F', '/PID', str(st['pid'])], capture_output=True)
            if r.returncode != 0:   # fall back to TerminateProcess so no test safe is ever left behind
                k = ctypes.WinDLL('kernel32'); k.OpenProcess.restype = ctypes.c_void_p
                h = k.OpenProcess(1, False, st['pid'])
                if h:
                    k.TerminateProcess(ctypes.c_void_p(h), 1); k.CloseHandle(ctypes.c_void_p(h))
            self.wait(lambda: self.status() is None, 5)

    def proxy_env(self):
        e = dict(self.env)
        j = json.loads((self.home / 'env.json').read_text())
        e.update(j)
        return e

    # ---------- the window ----------
    def hwnd(self, visible=True, timeout=10):
        h = self._hwnd(visible, timeout)
        if h:
            FRAMES[h] = Path(self.env['SMK_E2E_FRAME'])
        return h

    def _hwnd(self, visible=True, timeout=10):
        st = self.status()
        if not st:
            return None
        pid = st['pid']
        found = []
        CB = ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)

        def cb(h, _):
            p = W.DWORD()
            user32.GetWindowThreadProcessId(h, ctypes.byref(p))
            if p.value == pid:
                buf = ctypes.create_unicode_buffer(64)
                user32.GetWindowTextW(h, buf, 64)
                if buf.value == 'Smokescreen' and (not visible or user32.IsWindowVisible(h)):
                    found.append(h)
            return True
        end = time.time() + timeout
        while time.time() < end:
            found.clear()
            user32.EnumWindows(CB(cb), 0)
            if found:
                return found[0]
            time.sleep(0.1)
        return None


WM_KEYDOWN, WM_KEYUP, WM_MOUSEMOVE, WM_LBUTTONDOWN, WM_LBUTTONUP = 0x100, 0x101, 0x200, 0x201, 0x202
VK = {'\n': 0x0D, '\t': 0x09, '\x1b': 0x1B, '\b': 0x08, ' ': 0x20, '-': 0xBD, '.': 0xBE, ',': 0xBC}


def vk_for(ch):
    if ch in VK:
        return VK[ch]
    if ch.isalpha() and ch.islower() or ch.isdigit():
        return ord(ch.upper())
    raise ValueError(f'cannot post {ch!r}')


def post_key(hwnd, ch):
    vk = vk_for(ch)
    sc = user32.MapVirtualKeyW(vk, 0)
    user32.PostMessageW(hwnd, WM_KEYDOWN, vk, 1 | (sc << 16))
    time.sleep(0.03)  # let the window turn the key-down into a character first
    user32.PostMessageW(hwnd, WM_KEYUP, vk, 1 | (sc << 16) | (1 << 30) | (1 << 31))


def post_text(hwnd, s, delay=0.015):
    for ch in s:
        post_key(hwnd, ch)
        time.sleep(delay)
    time.sleep(0.2)


def create_vault(s, pw='correct-horse-9', tries=4):
    """Choose the passphrase in a new safe's window; returns the window."""
    return type_passphrase(s, pw + '\t' + pw + '\n', tries)


def unlock_window(s, pw='correct-horse-9', tries=4):
    """Unlock a test-build safe in its window; returns the window."""
    return type_passphrase(s, pw + '\n', tries)


def type_passphrase(s, text, tries=4):
    """Type into the window until the safe is unlocked. On a busy runner a
    try can miss keys: closing the window clears what it got, so each new
    try starts on empty fields."""
    for i in range(tries):
        s.run('ui')
        h = s.hwnd(timeout=15)
        time.sleep(1.5 + i)
        post_text(h, text)
        if s.wait(lambda: (s.status() or {}).get('unlocked'), 10):
            return h
        user32.PostMessageW(h, 0x0010, 0, 0)   # WM_CLOSE: hide it, emptying its fields
        s.wait(lambda: not user32.IsWindowVisible(h), 5)
    return h


def scale(hwnd):
    return user32.GetDpiForWindow(hwnd) / 96.0


def post_click(hwnd, x, y):
    s = scale(hwnd)
    px, py = int(x * s), int(y * s)
    lp = ((py & 0xFFFF) << 16) | (px & 0xFFFF)
    user32.PostMessageW(hwnd, WM_MOUSEMOVE, 0, lp)
    time.sleep(0.03)
    user32.PostMessageW(hwnd, WM_LBUTTONDOWN, 1, lp)
    user32.PostMessageW(hwnd, WM_LBUTTONUP, 0, lp)
    time.sleep(0.25)


def client_size(hwnd):
    r = W.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(r))
    s = scale(hwnd)
    return r.right / s, r.bottom / s


def client_bbox(hwnd):
    r = W.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(r))
    pt = W.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))
    return (pt.x, pt.y, pt.x + r.right, pt.y + r.bottom)


def to_front(hwnd):
    # Topmost without taking focus, so a screenshot sees it.
    user32.SetWindowPos(hwnd, W.HWND(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010 | 0x0040)
    time.sleep(0.4)


def print_window(hwnd):
    """The window's own pixels, from the compositor, wherever it is: works
    off screen and behind other windows, and never takes focus."""
    from PIL import Image
    gdi32 = ctypes.windll.gdi32
    r = W.RECT(); user32.GetWindowRect(hwnd, ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    hdc = user32.GetWindowDC(hwnd); mem = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h); old = gdi32.SelectObject(mem, bmp)
    ok = user32.PrintWindow(hwnd, mem, 2)  # PW_RENDERFULLCONTENT
    class BIH(ctypes.Structure):
        _fields_ = [('biSize', ctypes.c_uint32), ('biWidth', ctypes.c_int32), ('biHeight', ctypes.c_int32),
                    ('biPlanes', ctypes.c_uint16), ('biBitCount', ctypes.c_uint16), ('biCompression', ctypes.c_uint32),
                    ('biSizeImage', ctypes.c_uint32), ('a', ctypes.c_int32), ('b', ctypes.c_int32),
                    ('c', ctypes.c_uint32), ('d', ctypes.c_uint32)]
    bih = BIH(ctypes.sizeof(BIH), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(bih), 0)
    gdi32.SelectObject(mem, old); gdi32.DeleteObject(bmp); gdi32.DeleteDC(mem); user32.ReleaseDC(hwnd, hdc)
    img = Image.frombuffer('RGB', (w, h), buf.raw, 'raw', 'BGRX', 0, 1)
    # Crop to the client area.
    c = W.RECT(); user32.GetClientRect(hwnd, ctypes.byref(c))
    pt = W.POINT(0, 0); user32.ClientToScreen(hwnd, ctypes.byref(pt))
    x0, y0 = pt.x - r.left, pt.y - r.top
    return img.crop((x0, y0, x0 + c.right, y0 + c.bottom)), ok


FRAMES = {}   # window -> the frame file its test build writes


def read_frame(path):
    from PIL import Image
    data = path.read_bytes()
    head, px = data.split(b'\n', 1)
    w, h = map(int, head.split())
    return Image.frombuffer('RGB', (w, h), px, 'raw', 'BGRX', 0, 1)


def screenshot(hwnd, path, screen=False):
    """screen=True: a real screen capture (what a spying program would take);
    it needs the window on screen. Otherwise the window's own pixels."""
    if screen:
        from PIL import ImageGrab
        to_front(hwnd)
        img = ImageGrab.grab(bbox=client_bbox(hwnd), all_screens=True)
    elif hwnd in FRAMES:
        for _ in range(50):   # a window that just opened may not have drawn yet
            if FRAMES[hwnd].exists():
                break
            time.sleep(0.1)
        time.sleep(0.3)   # let a pending redraw land
        if not FRAMES[hwnd].exists():
            raise RuntimeError(f'the window drew no frame in 5 s ({FRAMES[hwnd]}): did the safe start?')
        img = read_frame(FRAMES[hwnd])
    else:
        raise RuntimeError('no Smokescreen window was found to capture: did the safe start?')
    img.save(path)
    return img


def ocr(hwnd, name='shot'):
    path = SCR / 't' / f'{name}.png'
    img = screenshot(hwnd, path)
    # Upscale and invert (light text on dark) for tesseract.
    from PIL import ImageOps
    big = ImageOps.invert(img.convert('L')).resize((img.width * 2, img.height * 2))
    big.save(SCR / 't' / f'{name}-ocr.png')
    out = subprocess.run([TESS, str(SCR / 't' / f'{name}-ocr.png'), 'stdout', '--psm', '11'], encoding='utf-8', errors='replace',
                         capture_output=True, text=True).stdout
    # Also a black-and-white copy: white text on the pink error strip is lost above.
    bw = img.convert('L').point(lambda v: 0 if v > 150 else 255).resize((img.width * 2, img.height * 2))
    bw.save(SCR / 't' / f'{name}-bw.png')
    out += ' ' + subprocess.run([TESS, str(SCR / 't' / f'{name}-bw.png'), 'stdout', '--psm', '11'], encoding='utf-8', errors='replace',
                                capture_output=True, text=True).stdout
    return ' '.join(out.split()).upper()


def post_wheel(hwnd, notches):
    """Mouse wheel: negative scrolls down."""
    d = (int(notches * 120)) & 0xFFFF
    user32.PostMessageW(hwnd, 0x020A, d << 16, 0)
    time.sleep(0.3)


def cert_popup_xy(hwnd):
    """Where the certificates pop-up's buttons are: (renew_all, row_renew(i))."""
    lw, lh = client_size(hwnd)
    mw = min(lw - 96, 820); mx = (lw - mw) / 2; my = 56; mh = lh - 112
    renew_all = (mx + mw - 28 - 80, my + mh - 72 + 22)
    btn_x = mx + mw - 28 - 16 - 100
    row = lambda i: (btn_x + 50, my + 76 + 34 + 54 * i + 27)
    return renew_all, row


def answer(hwnd, allow, lines=3):
    """Click ALLOW or DENY in the pop-up about a key's new place. lines: how
    many lines its key, site and place take together."""
    lw, lh = client_size(hwnd)
    mw = min(lw - 96, 720); right = (lw + mw) / 2 - 28
    mh = 314 + 22 * lines; my = max((lh - mh) / 2, 8)
    post_click(hwnd, right - (65 if allow else 205), my + mh - 60 + 22)
    time.sleep(0.4)


def drop_privileges():
    """Remove every privilege of this process except SeChangeNotifyPrivilege
    (which every program has), and so of the programs it starts. On an
    elevated account, such as GitHub's Windows runner, SeDebugPrivilege and
    the like open any process however it is locked; an ordinary program, the
    attacker these suites play, has none of them."""
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.GetCurrentProcess.restype = W.HANDLE
    advapi.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, ctypes.POINTER(W.HANDLE)]
    tok = W.HANDLE()
    if not advapi.OpenProcessToken(k.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(tok)):
        raise OSError(ctypes.get_last_error(), 'OpenProcessToken')

    class LA(ctypes.Structure):
        _fields_ = [('low', W.DWORD), ('high', W.LONG), ('attrs', W.DWORD)]
    size = W.DWORD()
    advapi.GetTokenInformation(tok, 3, None, 0, ctypes.byref(size))  # TokenPrivileges
    buf = ctypes.create_string_buffer(size.value)
    if not advapi.GetTokenInformation(tok, 3, buf, size, ctypes.byref(size)):
        raise OSError(ctypes.get_last_error(), 'GetTokenInformation')
    count = ctypes.c_uint32.from_buffer(buf).value
    privs = (LA * count).from_buffer(buf, 4)
    keep = LA()
    advapi.LookupPrivilegeValueW(None, 'SeChangeNotifyPrivilege', ctypes.byref(keep))
    gone = [p for p in privs if (p.low, p.high) != (keep.low, keep.high)]
    if gone:
        class TP(ctypes.Structure):
            _fields_ = [('count', W.DWORD), ('privs', LA * len(gone))]
        tp = TP(len(gone))
        for i, p in enumerate(gone):
            tp.privs[i] = LA(p.low, p.high, 0x4)  # SE_PRIVILEGE_REMOVED
        advapi.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None)
        if ctypes.get_last_error() not in (0, 1300):  # 1300: not all assigned
            raise OSError(ctypes.get_last_error(), 'AdjustTokenPrivileges')
    k.CloseHandle(tok)
    return len(gone)
