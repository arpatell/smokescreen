"""The passphrase check takes a while on purpose: nothing pressed or clicked meanwhile may count, and the window stays alive."""
import sys, time, json
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from smklib import *
# 18: slow enough for the clicks below to land while it runs.
s = Smk(E2E, 'passphrase', 47977, capture=True, extra={'SMK_E2E_WORK_FACTOR': '18'})
import atexit; atexit.register(lambda: s.kill())
GOOD = 'correct-horse-9'
s.run('ui'); h = s.hwnd(); time.sleep(1.5)
lw, lh = client_size(h)
UNLOCK = ((lw + 520) / 2 - 28 - 70, 300)
CREATE = (UNLOCK[0], 376)
LOCK = (lw - 32 - 190 - 10 - 190 - 10 - 45, lh - 44)
PASSPHRASE = (LOCK[0] - 45 - 10 - 75, lh - 44)

def fast_click(xy, n=1, gap=0.06):
    lp = (int(xy[1] * scale(h)) << 16) | int(xy[0] * scale(h))
    for _ in range(n):
        user32.PostMessageW(h, WM_MOUSEMOVE, 0, lp)
        user32.PostMessageW(h, WM_LBUTTONDOWN, 1, lp); user32.PostMessageW(h, WM_LBUTTONUP, 0, lp)
        time.sleep(gap)
def enter(n=1):
    for _ in range(n): post_key(h, '\n')
def settle(name):
    """What the window says once the check is done (a busy computer takes
    longer). From the first picture after it: messages clear themselves."""
    time.sleep(1)
    end = time.time() + 30
    while True:
        txt = ocr(h, name)
        if time.time() > end or not any(w in txt for w in ('UNLOCKING', 'CREATING', 'SAVING')): return txt

for _ in range(3):
    post_text(h, f'{GOOD}\t{GOOD}'); fast_click(CREATE, 4)
    if s.wait(lambda: (s.status() or {}).get('unlocked'), 6): break
txt = settle('pp-create')
check('creating with several clicks: once, and no error after it', 'NO KEYS' in txt and 'CHARACTERS' not in txt and 'NAME:' not in txt, txt)

for label, press in [('Enter, then clicks on UNLOCK', lambda: (enter(), fast_click(UNLOCK, 5))),
                     ('many clicks on UNLOCK', lambda: fast_click(UNLOCK, 8)),
                     ('Enter many times', lambda: enter(8)),
                     ('a click, then Enter', lambda: (fast_click(UNLOCK), enter(3)))]:
    post_click(h, *LOCK); time.sleep(0.6)
    check(f'{label}: locked first', 'NO KEYS' not in ocr(h, 'pp-locked'))
    post_text(h, GOOD); press(); txt = settle('pp-' + label.split()[0].lower())
    check('...the right passphrase unlocks, with no error', 'NO KEYS' in txt and 'WRONG' not in txt and 'NAME:' not in txt, txt)

post_click(h, *LOCK); time.sleep(0.6)
post_text(h, 'not-the-passphrase'); enter()
busy = SCR / 't' / 'pp-busy.frame'
time.sleep(0.15); busy.write_bytes(FRAMES[h].read_bytes())   # now; reading it takes longer than unlocking
fast_click(UNLOCK, 5); enter(3); txt = settle('pp-wrong')
FRAMES[0] = busy; was = ocr(0, 'pp-busy')
check('it says it is unlocking while it works', 'UNLOCKING' in was, was)
check('a wrong passphrase counts once, however often you click', 'WRONG PASSPHRASE' in txt and '4 LEFT' in txt, txt)
fast_click(UNLOCK); time.sleep(0.6); enter(); time.sleep(0.8); txt = ocr(h, 'pp-empty')
check('an empty box is not a wrong passphrase', '3 LEFT' not in txt and 'UNLOCKING' not in txt, txt)

# Closed while it works: programs get their keys, the window asks again.
s.run('stop'); s.wait(lambda: s.status() is None, 10); s.run('start'); h = s.hwnd(timeout=15); time.sleep(1.5)
post_text(h, GOOD); enter(); user32.PostMessageW(h, 0x10, 0, 0)
check('closed while unlocking: keys are ready', s.wait(lambda: (s.status() or {}).get('unlocked'), 8))
s.run('ui'); time.sleep(1); txt = ocr(h, 'pp-closed')
check('...and the window is locked', 'NO KEYS' not in txt and 'PASSPHRASE' in txt, txt)
post_text(h, GOOD); enter(); settle('pp-again')

# SAVE for a new passphrase sits where ADD is afterwards.
post_click(h, *PASSPHRASE); time.sleep(0.5)
for _ in range(3):   # typed again if a posted key got lost
    post_text(h, 'another-horse-9\tanother-horse-9'); fast_click((lw - 32 - 70, lh - 148 + 42), 6); txt = settle('pp-change')
    if 'DIFFER' not in txt: break
    post_click(h, 100, lh - 148 + 42)
check('changing it with several clicks: once, and no error after it', 'PASSPHRASE CHANGED' in txt and 'NAME:' not in txt, txt)
post_click(h, *LOCK); time.sleep(0.6); post_text(h, 'another-horse-9'); enter(); txt = settle('pp-new')
check('...and the new passphrase works', 'NO KEYS' in txt, txt)
sys.exit(0 if summary() else 1)
