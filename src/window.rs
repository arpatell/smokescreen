//! The approval window. It is drawn by the safe itself, pixel by pixel, so no
//! other program can read its text through accessibility APIs; it is excluded
//! from screenshots and screen recording; and it ignores keystrokes and clicks
//! that software generates. It is the only place a value is ever shown and the
//! only place the passphrase is ever typed.

use crate::platform;
use crate::safe::{Ask, Pass, Safe, UiEvent};
use crate::spots;
use crate::vault::{self, Vault};
use age::secrecy::SecretString;
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use winit::application::ApplicationHandler;
use winit::event::{
    DeviceEvent, DeviceId, ElementState, KeyEvent, MouseButton, MouseScrollDelta, RawKeyEvent,
    WindowEvent,
};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{Key, KeyCode, ModifiersState, NamedKey, PhysicalKey};
use winit::window::{Window, WindowId};
use zeroize::Zeroizing;

const FLAP_TTF: &[u8] = include_bytes!("../assets/fonts/BarlowCondensed-SemiBold.ttf");
const MONO_TTF: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Medium.ttf");

const PAGE: u32 = 0x2a2d31;
const BOARD: u32 = 0x0b0b0c;
const CELL: u32 = 0x151618;
const CELL_TOP: u32 = 0x1a1b1e;
const FIELD: u32 = 0x111214;
const EDGE: u32 = 0x34373c;
const RULE: u32 = 0x1d1f22;
const MID: u32 = 0x5b5e63;
const LIGHT: u32 = 0xa7aaaf;
const WHITE: u32 = 0xf2f2f2;
const ACCENT: u32 = 0xf6025e;
const INK: u32 = 0x0b0b0c;
const OPEN: u32 = 0x3d0519;
const OPEN_TOP: u32 = 0x470720;

/// Keys that do the same thing count as the same press: either Enter submits,
/// whichever one the keyboard and the window each report.
fn same_key(k: PhysicalKey) -> PhysicalKey {
    match k {
        PhysicalKey::Code(KeyCode::NumpadEnter) => PhysicalKey::Code(KeyCode::Enter),
        other => other,
    }
}

/// Test builds only (SMK_E2E_OFFSCREEN): open the window off screen and never
/// take focus, so tests don't get in the way of whoever uses the computer.
fn offscreen() -> bool {
    cfg!(feature = "e2e") && std::env::var_os("SMK_E2E_OFFSCREEN").is_some()
}

/// A timer, which only test builds may shorten (SMK_E2E_<NAME>=seconds).
fn timer(name: &str, default: u64) -> Duration {
    let over = cfg!(feature = "e2e")
        .then(|| std::env::var(format!("SMK_E2E_{name}")).ok())
        .flatten()
        .and_then(|v| v.parse().ok());
    Duration::from_secs(over.unwrap_or(default))
}
fn session_idle() -> Duration {
    timer("SESSION_IDLE", 300)
}
fn reveal_for() -> Duration {
    timer("REVEAL_FOR", 30)
}
/// Clicks this soon after another in the same place are the same click.
const AGAIN: Duration = Duration::from_millis(400);

fn cooldown() -> Duration {
    timer("COOLDOWN", 60)
}
const MAX_WRONG: u32 = 5;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum F {
    NewPass,
    Again,
    Pass,
    Name,
    Value,
    Sites,
    Edit,
}

#[derive(Clone, PartialEq, Debug)]
enum A {
    Create,
    Unlock,
    Reveal(String),
    Hide,
    Rotate(String),
    Sites(String),
    Delete(String),
    Save,
    Cancel,
    Add,
    ShowValue,
    Passphrase,
    Lock,
    Close,
    Pause,
    Certs,
    /// RENEW on one certificate's row (its first domain).
    RenewCert(String),
    RemoveOldCerts,
    /// The answer to a program putting a key in a new place.
    Answer(Ask, bool),
}

#[derive(Clone, Copy, PartialEq)]
enum Hit {
    Field(F),
    Btn(usize),
}

#[derive(Clone, PartialEq)]
enum Edit {
    Rotate(String),
    Sites(String),
    Delete(String),
    Passphrase,
    /// The certificates panel: what smk has, and RENEW ALL.
    Certs {
        /// Domains, made, renews (seconds since 1970), per authority.
        certs: Vec<(Vec<String>, u64, u64)>,
        old_in_windows: usize,
    },
}

#[derive(Clone)]
struct Row {
    name: String,
    sites: Vec<String>,
    spots: Vec<String>,
    updated: String,
    tampered: bool,
}

struct Fonts {
    flap: fontdue::Font,
    mono: fontdue::Font,
    cache: HashMap<(bool, u32, char), (fontdue::Metrics, Vec<u8>)>,
}

impl Fonts {
    fn new() -> Fonts {
        let s = fontdue::FontSettings::default();
        Fonts {
            flap: fontdue::Font::from_bytes(FLAP_TTF, s).expect("font"),
            mono: fontdue::Font::from_bytes(MONO_TTF, fontdue::FontSettings::default())
                .expect("font"),
            cache: HashMap::new(),
        }
    }

    fn glyph(&mut self, mono: bool, px: f32, c: char) -> &(fontdue::Metrics, Vec<u8>) {
        let key = (mono, (px * 4.0) as u32, c);
        if !self.cache.contains_key(&key) {
            let f = if mono { &self.mono } else { &self.flap };
            let g = f.rasterize(c, px);
            self.cache.insert(key, g);
        }
        &self.cache[&key]
    }

    fn ascent(&self, mono: bool, px: f32) -> f32 {
        let f = if mono { &self.mono } else { &self.flap };
        f.horizontal_line_metrics(px)
            .map(|m| m.ascent)
            .unwrap_or(px * 0.8)
    }

    fn width(&mut self, mono: bool, px: f32, track: f32, s: &str) -> f32 {
        s.chars()
            .map(|c| self.glyph(mono, px, c).0.advance_width + track)
            .sum::<f32>()
            - if s.is_empty() { 0.0 } else { track }
    }
}

/// Drawing in logical units onto a physical-pixel buffer.
struct Paint<'a> {
    buf: &'a mut [u32],
    w: usize,
    h: usize,
    s: f32,
    fonts: &'a mut Fonts,
    hits: &'a mut Vec<([f32; 4], Hit)>,
    buttons: &'a mut Vec<A>,
}

fn blend(dst: u32, src: u32, a: u8) -> u32 {
    let a = a as u32;
    let ch = |shift: u32| {
        let d = (dst >> shift) & 0xff;
        let c = (src >> shift) & 0xff;
        ((c * a + d * (255 - a)) / 255) << shift
    };
    ch(16) | ch(8) | ch(0)
}

#[allow(clippy::too_many_arguments)]
impl Paint<'_> {
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, c: u32) {
        let (x0, y0) = (
            (x * self.s).round().max(0.0) as usize,
            (y * self.s).round().max(0.0) as usize,
        );
        let x1 = (((x + w) * self.s).round() as usize).min(self.w);
        let y1 = (((y + h) * self.s).round() as usize).min(self.h);
        for row in y0..y1 {
            let line = &mut self.buf[row * self.w..row * self.w + self.w];
            for px in line.iter_mut().take(x1).skip(x0) {
                *px = c;
            }
        }
    }

    /// Darken everything drawn so far, behind a pop-up.
    fn dim(&mut self) {
        for px in self.buf.iter_mut() {
            *px = (*px >> 2) & 0x3f3f3f;
        }
    }

    fn frame(&mut self, x: f32, y: f32, w: f32, h: f32, c: u32) {
        let t = 1.0 / self.s.max(1.0);
        let t = t.max(1.0 / self.s);
        self.rect(x, y, w, t, c);
        self.rect(x, y + h - t, w, t, c);
        self.rect(x, y, t, h, c);
        self.rect(x + w - t, y, t, h, c);
    }

    /// Draw text with its top at `y`. Returns the logical width.
    fn text(&mut self, mono: bool, px: f32, track: f32, x: f32, y: f32, c: u32, s: &str) -> f32 {
        let ppx = px * self.s;
        let asc = self.fonts.ascent(mono, ppx);
        let mut pen = x * self.s;
        let base = y * self.s + asc;
        for ch in s.chars() {
            let (m, bitmap) = self.fonts.glyph(mono, ppx, ch).clone();
            let gx = (pen + m.xmin as f32).round() as i64;
            let gy = (base - m.height as f32 - m.ymin as f32).round() as i64;
            for row in 0..m.height {
                let yy = gy + row as i64;
                if yy < 0 || yy >= self.h as i64 {
                    continue;
                }
                for col in 0..m.width {
                    let xx = gx + col as i64;
                    if xx < 0 || xx >= self.w as i64 {
                        continue;
                    }
                    let a = bitmap[row * m.width + col];
                    if a > 0 {
                        let i = yy as usize * self.w + xx as usize;
                        self.buf[i] = blend(self.buf[i], c, a);
                    }
                }
            }
            pen += m.advance_width + track * self.s;
        }
        (pen / self.s) - x
    }

    fn width(&mut self, mono: bool, px: f32, track: f32, s: &str) -> f32 {
        self.fonts.width(mono, px * self.s, track * self.s, s) / self.s
    }

    /// Fit text into `max` logical px, ending in an ellipsis when cut.
    fn fit(&mut self, mono: bool, px: f32, track: f32, max: f32, s: &str) -> String {
        if self.width(mono, px, track, s) <= max {
            return s.to_string();
        }
        let mut out: String = s.to_string();
        while !out.is_empty() && self.width(mono, px, track, &format!("{out}...")) > max {
            out.pop();
        }
        format!("{out}...")
    }

    /// A split-flap cell with one character.
    fn flap(&mut self, x: f32, y: f32, w: f32, h: f32, ch: char, fg: u32, top: u32, bottom: u32) {
        self.rect(x, y, w, h / 2.0, top);
        self.rect(x, y + h / 2.0, w, h / 2.0, bottom);
        let px = h * 0.66;
        let s = ch.to_string();
        let tw = self.width(false, px, 0.0, &s);
        let asc = self.fonts.ascent(false, px * self.s) / self.s;
        self.text(
            false,
            px,
            0.0,
            x + (w - tw) / 2.0,
            y + (h - asc) / 2.0 + asc * 0.02,
            fg,
            &s,
        );
        self.rect(x, y + h / 2.0 - 0.5, w, 1.0, 0x000000);
    }

    fn flaps(&mut self, x: f32, y: f32, w: f32, h: f32, gap: f32, s: &str, fg: u32) -> f32 {
        for (i, ch) in s.chars().enumerate() {
            self.flap(x + i as f32 * (w + gap), y, w, h, ch, fg, CELL_TOP, CELL);
        }
        s.chars().count() as f32 * (w + gap)
    }

    fn label(&mut self, x: f32, y: f32, s: &str) {
        self.text(false, 13.0, 2.2, x, y, LIGHT, s);
    }

    fn button(&mut self, x: f32, y: f32, w: f32, h: f32, label: &str, style: u8, action: A) {
        // style 0 = plain, 1 = go (accent outline), 2 = armed (accent fill)
        let (bg, edge, fg) = match style {
            1 => (FIELD, ACCENT, ACCENT),
            2 => (ACCENT, ACCENT, INK),
            _ => (FIELD, EDGE, WHITE),
        };
        self.rect(x, y, w, h, bg);
        self.frame(x, y, w, h, edge);
        let tw = self.width(false, 15.0, 2.4, label);
        self.text(
            false,
            15.0,
            2.4,
            x + (w - tw) / 2.0,
            y + (h - 15.0) / 2.0 - 1.0,
            fg,
            label,
        );
        self.buttons.push(action);
        self.hits
            .push(([x, y, w, h], Hit::Btn(self.buttons.len() - 1)));
    }

    fn field(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        id: F,
        text: &str,
        hidden: bool,
        focused: bool,
    ) {
        self.rect(x, y, w, h, FIELD);
        self.frame(x, y, w, h, if focused { ACCENT } else { EDGE });
        let shown: String = if hidden {
            "*".repeat(text.chars().count())
        } else {
            text.to_string()
        };
        // Show the end of long input.
        let mut view = shown.clone();
        while !view.is_empty() && self.width(true, 15.0, 0.0, &view) > w - 24.0 {
            view.remove(0);
        }
        let tw = self.text(
            true,
            15.0,
            0.0,
            x + 12.0,
            y + (h - 15.0) / 2.0,
            WHITE,
            &view,
        );
        if focused {
            self.rect(x + 12.0 + tw + 1.0, y + 9.0, 2.0, h - 18.0, ACCENT);
        }
        self.hits.push(([x, y, w, h], Hit::Field(id)));
    }
}

enum Screen {
    Setup,
    Locked,
    Board,
}

/// On Windows, input only counts when it came from a physical keyboard or
/// mouse. Test builds (feature `e2e`) skip this so the tests can type.
fn gated() -> bool {
    cfg!(windows) && !cfg!(feature = "e2e")
}

struct App {
    safe: Arc<Safe>,
    window: Option<Rc<Window>>,
    surface: Option<softbuffer::Surface<Rc<Window>, Rc<Window>>>,
    fonts: Fonts,
    screen: Screen,
    session: bool,
    last_input: Instant,
    pending: Option<(String, String)>,
    reason: String,
    fields: HashMap<F, Zeroizing<String>>,
    focus: Option<F>,
    show_value: bool,
    revealed: Option<(String, Zeroizing<String>, Instant)>,
    /// The question on screen, and since when.
    asked: Option<(Ask, Instant)>,
    edit: Option<Edit>,
    message: (String, bool),
    message_at: Instant,
    wrong: u32,
    cooldown: Option<Instant>,
    /// Passphrase work running in the background. Until it is done, keys and
    /// clicks do nothing. `false`: the window was closed meanwhile.
    busy: Option<(Pass, bool)>,
    /// When that last ended: what was still aimed at the screen before it
    /// must not land on the one after.
    settled: Option<Instant>,
    last_click: Option<((f32, f32), Instant)>,
    scroll: usize,
    /// The certificates pop-up's scroll position and how many rows fit.
    cert_scroll: usize,
    cert_rows_shown: usize,
    mouse: (f32, f32),
    mods: ModifiersState,
    /// Key presses and clicks Windows' raw-input stream saw from a physical
    /// device, waiting to be paired with the window message they produced.
    hw_keys: Vec<(PhysicalKey, Instant)>,
    hw_clicks: Vec<Instant>,
    pend_keys: Vec<(KeyEvent, Instant)>,
    pend_clicks: Vec<((f32, f32), Instant)>,
    hw_ctrl: bool,
    hw_shift: bool,
    hwnd: isize,
    hits: Vec<([f32; 4], Hit)>,
    buttons: Vec<A>,
    rows: Vec<Row>,
    visible_rows: usize,
}

pub fn run(safe: Arc<Safe>) -> vault::Result<()> {
    let event_loop = EventLoop::<UiEvent>::with_user_event()
        .build()
        .map_err(|e| format!("cannot start the window system: {e}"))?;
    *safe.ui.lock().unwrap() = Some(event_loop.create_proxy());
    // The safe starts at login with every key sealed: ask for the passphrase
    // once, so programs can use keys until the next login.
    if Vault::exists() {
        let _ = event_loop.create_proxy().send_event(UiEvent::Prompt {
            reason: "UNLOCK SO PROGRAMS CAN USE KEYS".into(),
        });
    }
    let checker = safe.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
            checker.renew_if_expiring();
        }
    });
    let ticker = event_loop.create_proxy();
    std::thread::spawn(move || {
        while ticker.send_event(UiEvent::Tick).is_ok() {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    let mut app = App {
        safe,
        window: None,
        surface: None,
        fonts: Fonts::new(),
        screen: Screen::Locked,
        session: false,
        last_input: Instant::now(),
        pending: None,
        reason: String::new(),
        fields: HashMap::new(),
        focus: None,
        show_value: false,
        revealed: None,
        asked: None,
        edit: None,
        message: (String::new(), false),
        message_at: Instant::now(),
        wrong: 0,
        cooldown: None,
        busy: None,
        settled: None,
        last_click: None,
        scroll: 0,
        cert_scroll: 0,
        cert_rows_shown: 0,
        mouse: (0.0, 0.0),
        mods: ModifiersState::empty(),
        hw_keys: Vec::new(),
        hw_clicks: Vec::new(),
        pend_keys: Vec::new(),
        pend_clicks: Vec::new(),
        hw_ctrl: false,
        hw_shift: false,
        hwnd: 0,
        hits: Vec::new(),
        buttons: Vec::new(),
        rows: Vec::new(),
        visible_rows: 0,
    };
    event_loop.set_control_flow(ControlFlow::Wait);
    event_loop.run_app(&mut app).map_err(|e| e.to_string())
}

/// What the window says after saving a value.
fn saved(done: &str, name: &str, value: &str) -> String {
    if value.chars().count() < vault::MIN_VALUE {
        format!("{done} {name} - TOO SHORT FOR PROGRAMS TO USE")
    } else {
        format!("{done} {name}")
    }
}

impl App {
    fn say(&mut self, msg: impl Into<String>, err: bool) {
        self.message = (msg.into().to_ascii_uppercase(), err);
        self.message_at = Instant::now();
    }

    fn load_rows(&mut self) {
        let tampered = self.safe.state.lock().unwrap().tampered.clone();
        self.rows = Vault::load()
            .map(|v| {
                v.secrets
                    .iter()
                    .map(|(n, e)| Row {
                        name: n.clone(),
                        sites: e.hosts.clone(),
                        spots: e.spots.clone(),
                        updated: if e.pending {
                            "NO VALUE".into()
                        } else {
                            vault::date(e.updated)
                        },
                        tampered: tampered.contains(n),
                    })
                    .collect()
            })
            .unwrap_or_default();
    }

    fn show(&mut self, el: &ActiveEventLoop) {
        if self.window.is_none() {
            let attrs = Window::default_attributes()
                .with_title("Smokescreen")
                .with_window_icon(app_icon(32))
                .with_inner_size(winit::dpi::LogicalSize::new(1040.0, 700.0))
                .with_min_inner_size(winit::dpi::LogicalSize::new(1000.0, 560.0));
            #[cfg(windows)]
            let attrs = {
                use winit::platform::windows::WindowAttributesExtWindows;
                attrs.with_taskbar_icon(app_icon(256))
            };
            let attrs = if offscreen() {
                attrs
                    .with_position(winit::dpi::PhysicalPosition::new(-30000, -30000))
                    .with_active(false)
            } else {
                attrs
            };
            let Ok(window) = el.create_window(attrs) else {
                return;
            };
            let window = Rc::new(window);
            // Hide the window from screen capture (Windows, macOS).
            #[cfg(any(windows, target_os = "macos"))]
            {
                use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
                if let Ok(h) = window.window_handle() {
                    match h.as_raw() {
                        #[cfg(windows)]
                        RawWindowHandle::Win32(w) => {
                            self.hwnd = w.hwnd.get();
                            platform::exclude_from_capture(self.hwnd)
                        }
                        #[cfg(target_os = "macos")]
                        RawWindowHandle::AppKit(a) => {
                            platform::exclude_from_capture(a.ns_view.as_ptr() as isize)
                        }
                        _ => {}
                    }
                }
            }
            let Ok(ctx) = softbuffer::Context::new(window.clone()) else {
                return;
            };
            let Ok(surface) = softbuffer::Surface::new(&ctx, window.clone()) else {
                return;
            };
            self.surface = Some(surface);
            self.window = Some(window);
        }
        if let Some(w) = &self.window {
            w.set_visible(true);
            w.set_minimized(false);
            if !offscreen() {
                w.focus_window();
            }
            w.request_redraw();
        }
    }

    fn hide(&mut self) {
        self.end_session();
        if let Some((_, open)) = &mut self.busy {
            *open = false;
        }
        if let Some(w) = &self.window {
            w.set_visible(false);
        }
    }

    fn end_session(&mut self) {
        self.session = false;
        self.revealed = None;
        self.edit = None;
        self.fields.clear();
        self.pending = None;
        self.reason.clear();
        self.show_value = false;
        self.screen = if Vault::exists() {
            Screen::Locked
        } else {
            Screen::Setup
        };
        self.focus = Some(if Vault::exists() { F::Pass } else { F::NewPass });
    }

    fn take(&mut self, f: F) -> Zeroizing<String> {
        self.fields.remove(&f).unwrap_or_default()
    }

    fn apply_pending(&mut self) {
        let Some((action, name)) = self.pending.take() else {
            return;
        };
        match action.as_str() {
            "reveal" => self.act(A::Reveal(name)),
            "rotate" => self.act(A::Rotate(name)),
            "sites" => self.act(A::Sites(name)),
            "delete" => self.act(A::Delete(name)),
            _ => {}
        }
        if let Some(i) = self
            .rows
            .iter()
            .position(|r| Some(&r.name) == self.target_name().as_ref())
        {
            self.show_row(i);
        }
    }

    fn target_name(&self) -> Option<String> {
        match &self.edit {
            Some(Edit::Rotate(n) | Edit::Sites(n) | Edit::Delete(n)) => Some(n.clone()),
            _ => self.revealed.as_ref().map(|r| r.0.clone()),
        }
    }

    /// Work on a passphrase takes a second or so, on purpose (each guess at
    /// it costs the same): off this thread, so the window stays alive.
    fn pass(&mut self, what: Pass, text: Zeroizing<String>) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some((what, true));
        self.message = (String::new(), false);
        let pass = SecretString::from(text.to_string());
        let safe = self.safe.clone();
        std::thread::spawn(move || {
            let done = match what {
                Pass::Create => safe.create(&pass),
                Pass::Unlock => safe.unlock(&pass),
                Pass::Change => safe.change_passphrase(&pass),
            };
            safe.notify(UiEvent::Passed(what, done));
        });
    }

    fn passed(&mut self, what: Pass, result: vault::Result<()>) {
        let open = self.busy.take().is_some_and(|(_, open)| open);
        self.settled = Some(Instant::now());
        // The buttons on screen are still the ones from before.
        self.hits.clear();
        match result {
            Ok(()) if what == Pass::Change => {
                self.edit = None;
                self.focus = None;
                self.say("PASSPHRASE CHANGED", false);
            }
            Ok(()) => {
                self.wrong = 0;
                if !open {
                    // Closed while it ran: programs can use keys, but the
                    // window asks again.
                    return self.end_session();
                }
                self.last_input = Instant::now();
                self.session = true;
                self.screen = Screen::Board;
                self.focus = (what == Pass::Create).then_some(F::Name);
                self.load_rows();
                let n = self.safe.state.lock().unwrap().tampered.len();
                if n > 0 {
                    self.say(format!("{n} KEY(S) CHANGED OUTSIDE SMK"), true);
                } else {
                    // Success needs no message, and clears any earlier error.
                    self.message = (String::new(), false);
                }
                self.apply_pending();
            }
            Err(e) if e == "wrong passphrase" => {
                self.wrong += 1;
                if self.wrong >= MAX_WRONG {
                    self.cooldown = Some(Instant::now());
                    self.say("WRONG PASSPHRASE - WAIT 60S", true);
                } else {
                    self.say(
                        format!("WRONG PASSPHRASE - {} LEFT", MAX_WRONG - self.wrong),
                        true,
                    );
                }
            }
            Err(e) => self.say(e, true),
        }
    }

    /// Whether a click or Enter now can only be left over from before.
    fn stale(&self) -> bool {
        self.busy.is_some() || self.settled.is_some_and(|t| t.elapsed() < AGAIN)
    }

    fn act(&mut self, a: A) {
        match a {
            A::Create => {
                let (p1, p2) = (self.take(F::NewPass), self.take(F::Again));
                if let Some(why) = vault::passphrase_problem(&p1) {
                    return self.say(why, true);
                }
                if p1 != p2 {
                    return self.say("PASSPHRASES DIFFER", true);
                }
                self.pass(Pass::Create, p1);
            }
            A::Unlock => {
                // Nothing typed is not a wrong passphrase.
                if self.fields.get(&F::Pass).is_none_or(|p| p.is_empty()) {
                    return;
                }
                if let Some(t) = self.cooldown {
                    if t.elapsed() < cooldown() {
                        self.take(F::Pass);
                        return self.say(
                            format!("WAIT {}S", (cooldown() - t.elapsed()).as_secs() + 1),
                            true,
                        );
                    }
                    self.cooldown = None;
                    self.wrong = 0;
                }
                let pass = self.take(F::Pass);
                self.pass(Pass::Unlock, pass);
            }
            A::Reveal(name) => match self.safe.reveal(&name) {
                Ok(v) => {
                    self.edit = None;
                    self.revealed = Some((name, v, Instant::now()));
                }
                Err(e) => self.say(e, true),
            },
            A::Hide => self.revealed = None,
            A::Rotate(name) => {
                self.revealed = None;
                self.fields.remove(&F::Edit);
                self.edit = Some(Edit::Rotate(name));
                self.focus = Some(F::Edit);
            }
            A::Sites(name) => {
                self.revealed = None;
                let current = self
                    .rows
                    .iter()
                    .find(|r| r.name == name)
                    .map(|r| [r.sites.clone(), r.spots.clone()].concat().join(", "))
                    .unwrap_or_default();
                self.fields.insert(F::Edit, Zeroizing::new(current));
                self.edit = Some(Edit::Sites(name));
                self.focus = Some(F::Edit);
            }
            A::Delete(name) => {
                self.revealed = None;
                self.edit = Some(Edit::Delete(name));
            }
            A::Passphrase => {
                self.revealed = None;
                self.fields.remove(&F::NewPass);
                self.fields.remove(&F::Again);
                self.edit = Some(Edit::Passphrase);
                self.focus = Some(F::NewPass);
            }
            A::Cancel => {
                self.edit = None;
                self.fields.remove(&F::Edit);
                self.focus = None;
            }
            A::Save => {
                let Some(edit) = self.edit.clone() else {
                    return;
                };
                let result = match &edit {
                    Edit::Rotate(n) => {
                        let v = self.take(F::Edit);
                        if v.is_empty() {
                            return self.say("EMPTY VALUE", true);
                        }
                        self.safe
                            .replace(n, Some(&v), None, None)
                            .map(|_| saved("ROTATED", n, &v))
                    }
                    Edit::Sites(n) => {
                        let s = self.take(F::Edit);
                        spots::split_sites(std::slice::from_ref(&*s))
                            .and_then(|(hosts, spots)| {
                                self.safe.replace(n, None, Some(&hosts), Some(&spots))
                            })
                            .map(|_| format!("SITES SET FOR {n}"))
                    }
                    Edit::Delete(n) => self.safe.delete(n).map(|_| format!("DELETED {n}")),
                    Edit::Certs { .. } => self
                        .safe
                        .renew_certs(None)
                        .map(|_| "CERTIFICATES RENEWED".into()),
                    Edit::Passphrase => {
                        let (p1, p2) = (self.take(F::NewPass), self.take(F::Again));
                        if let Some(why) = vault::passphrase_problem(&p1) {
                            return self.say(why, true);
                        }
                        if p1 != p2 {
                            return self.say("PASSPHRASES DIFFER", true);
                        }
                        return self.pass(Pass::Change, p1);
                    }
                };
                match result {
                    Ok(m) if matches!(edit, Edit::Certs { .. }) => {
                        self.act(A::Certs);
                        self.say(m, false);
                    }
                    Ok(m) => {
                        self.edit = None;
                        self.focus = None;
                        self.load_rows();
                        self.say(m, false);
                    }
                    Err(e) => self.say(e, true),
                }
            }
            A::Add => {
                let name = self
                    .fields
                    .get(&F::Name)
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let value = self.fields.get(&F::Value).cloned().unwrap_or_default();
                let sites_text = self
                    .fields
                    .get(&F::Sites)
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                if !vault::valid_name(&name) {
                    return self.say("NAME: LETTERS, DIGITS, _", true);
                }
                if value.is_empty() {
                    return self.say("EMPTY VALUE", true);
                }
                let (mut sites, spots) = match spots::split_sites(&[sites_text]) {
                    Ok(s) => s,
                    Err(e) => return self.say(e, true),
                };
                if sites.is_empty() {
                    sites = vault::default_hosts(&name);
                }
                let exists = self.rows.iter().any(|r| r.name == name);
                let result = if exists {
                    self.safe.replace(
                        &name,
                        Some(&value),
                        (!sites.is_empty()).then_some(&sites[..]),
                        (!spots.is_empty()).then_some(&spots[..]),
                    )
                } else {
                    self.safe.add(&name, &value, &sites, &spots).map(|_| ())
                };
                match result {
                    Ok(()) => {
                        self.fields.remove(&F::Name);
                        self.fields.remove(&F::Value);
                        self.fields.remove(&F::Sites);
                        self.load_rows();
                        let done = if exists { "REPLACED" } else { "ADDED" };
                        self.say(saved(done, &name, &value), false);
                    }
                    Err(e) => self.say(e, true),
                }
            }
            A::ShowValue => self.show_value = !self.show_value,
            // Lock this window (and maybe hide it). Programs keep using keys.
            A::Lock => self.end_session(),
            A::Close => self.hide(),
            // Programs stop getting keys (they get placeholders) until the
            // passphrase is typed again. The safe keeps running.
            A::Certs => {
                let old = self.edit.clone();
                self.revealed = None;
                self.edit = Some(Edit::Certs {
                    certs: self.safe.cert_info(),
                    old_in_windows: platform::trusted_smk_certs().len(),
                });
                // Reopened after a RENEW: stay where you were.
                if !matches!(old, Some(Edit::Certs { .. })) {
                    self.cert_scroll = 0;
                }
                self.focus = None;
            }
            A::RenewCert(id) => match self.safe.renew_certs(Some(std::slice::from_ref(&id))) {
                Ok(_) => {
                    self.act(A::Certs);
                    self.say(format!("RENEWED {}", id.to_uppercase()), false);
                }
                Err(e) => self.say(e, true),
            },
            A::RemoveOldCerts => {
                // Windows asks about each one: off this thread, so the window
                // keeps drawing while its dialog is up.
                std::thread::spawn(|| {
                    for hash in platform::trusted_smk_certs() {
                        platform::untrust_hash(&hash);
                    }
                });
                self.edit = None;
                self.say("REMOVING OLD CERTIFICATES FROM WINDOWS", false);
            }
            A::Answer(ask, allow) => {
                // Only the question that has been on screen long enough to
                // read: a click meant for what was there before doesn't count.
                let read = self
                    .asked
                    .as_ref()
                    .is_some_and(|(a, t)| *a == ask && t.elapsed() >= Duration::from_secs(1));
                if !read {
                    return;
                }
                match self.safe.answer(&ask, allow) {
                    Ok(()) => {
                        self.load_rows();
                        let done = if allow { "ALLOWED" } else { "DENIED" };
                        self.say(format!("{done} FOR {}", ask.name), false);
                    }
                    Err(e) => self.say(e, true),
                }
            }
            A::Pause => {
                self.safe.pause();
                self.end_session();
                self.reason = "KEYS PAUSED - UNLOCK TO RESUME".into();
            }
        }
    }

    fn ctrl(&self) -> bool {
        if gated() {
            self.hw_ctrl
        } else {
            self.mods.control_key() || self.mods.super_key()
        }
    }

    fn shift(&self) -> bool {
        if gated() {
            self.hw_shift
        } else {
            self.mods.shift_key()
        }
    }

    fn accept_key(&mut self, ev: &KeyEvent) {
        let enter = ev.logical_key == Key::Named(NamedKey::Enter);
        let escape = ev.logical_key == Key::Named(NamedKey::Escape);
        // Held down, Enter is still one Enter.
        if (self.busy.is_some() && !escape) || (enter && (ev.repeat || self.stale())) {
            return;
        }
        self.last_input = Instant::now();
        self.key(ev);
        if let Some(w) = &self.window {
            w.request_redraw();
        }
    }

    fn accept_click(&mut self, at: (f32, f32)) {
        // A double click, or any number of quick ones, is one click.
        let again = self.last_click.is_some_and(|((x, y), t)| {
            t.elapsed() < AGAIN && (x - at.0).abs() < 8.0 && (y - at.1).abs() < 8.0
        });
        if !again && !self.stale() {
            self.last_input = Instant::now();
            self.click(at);
        }
        // After what it did, which may have taken a while.
        self.last_click = Some((at, Instant::now()));
        if let Some(w) = &self.window {
            w.request_redraw();
        }
    }

    /// Pair window input with raw input from a physical device, in either
    /// order. Anything left unpaired for half a second is dropped.
    fn pair(&mut self) {
        const WINDOW: Duration = Duration::from_millis(500);
        self.hw_keys.retain(|(_, t)| t.elapsed() < WINDOW);
        self.hw_clicks.retain(|t| t.elapsed() < WINDOW);
        self.pend_keys.retain(|(_, t)| t.elapsed() < WINDOW);
        self.pend_clicks.retain(|(_, t)| t.elapsed() < WINDOW);
        let mut i = 0;
        while i < self.pend_keys.len() {
            let code = same_key(self.pend_keys[i].0.physical_key);
            if let Some(j) = self.hw_keys.iter().position(|(k, _)| same_key(*k) == code) {
                self.hw_keys.remove(j);
                let (ev, _) = self.pend_keys.remove(i);
                self.accept_key(&ev);
            } else {
                i += 1;
            }
        }
        while !self.pend_clicks.is_empty() && !self.hw_clicks.is_empty() {
            self.hw_clicks.remove(0);
            let (at, _) = self.pend_clicks.remove(0);
            self.accept_click(at);
        }
    }

    /// Scroll only if row `i` is not already on screen.
    fn show_row(&mut self, i: usize) {
        if i < self.scroll || i >= self.scroll + self.visible_rows.max(1) {
            self.scroll = i.saturating_sub(2);
        }
    }

    fn submit(&mut self) {
        let a = match (&self.screen, self.focus) {
            (Screen::Setup, _) => A::Create,
            (Screen::Locked, _) => A::Unlock,
            (Screen::Board, Some(F::Edit | F::NewPass | F::Again)) => A::Save,
            (Screen::Board, Some(F::Name | F::Value | F::Sites)) => A::Add,
            _ => return,
        };
        self.act(a);
    }

    fn visible_fields(&self) -> Vec<F> {
        match self.screen {
            Screen::Setup => vec![F::NewPass, F::Again],
            Screen::Locked => vec![F::Pass],
            Screen::Board => match &self.edit {
                Some(Edit::Rotate(_) | Edit::Sites(_)) => vec![F::Edit],
                Some(Edit::Passphrase) => vec![F::NewPass, F::Again],
                _ => vec![F::Name, F::Value, F::Sites],
            },
        }
    }

    fn key(&mut self, ev: &KeyEvent) {
        // A question is up: only the mouse answers it. Escape closes the
        // window, which leaves it open.
        if self.asked.is_some() {
            if ev.logical_key == Key::Named(NamedKey::Escape) {
                self.hide();
            }
            return;
        }
        match &ev.logical_key {
            Key::Named(NamedKey::Enter) => self.submit(),
            Key::Named(NamedKey::Tab) => {
                let fs = self.visible_fields();
                let i = self.focus.and_then(|f| fs.iter().position(|x| *x == f));
                let next = match i {
                    Some(i) if self.shift() => (i + fs.len() - 1) % fs.len(),
                    Some(i) => (i + 1) % fs.len(),
                    None => 0,
                };
                self.focus = fs.get(next).copied();
            }
            Key::Named(NamedKey::Escape) => {
                if self.edit.is_some() || self.revealed.is_some() {
                    self.edit = None;
                    self.revealed = None;
                } else {
                    self.hide();
                }
            }
            Key::Named(NamedKey::Backspace) => {
                if let Some(f) = self.focus {
                    self.fields.entry(f).or_default().pop();
                }
            }
            Key::Character(c) if self.ctrl() => {
                if c.eq_ignore_ascii_case("v")
                    && let Some(f) = self.focus
                    && let Ok(mut cb) = arboard::Clipboard::new()
                    && let Ok(text) = cb.get_text()
                {
                    let text: String = text.chars().filter(|c| !c.is_control()).collect();
                    self.fields.entry(f).or_default().push_str(&text);
                }
            }
            _ => {
                if let (Some(f), Some(t)) = (self.focus, ev.text.as_ref()) {
                    let t: String = t.chars().filter(|c| !c.is_control()).collect();
                    self.fields.entry(f).or_default().push_str(&t);
                }
            }
        }
    }

    fn click(&mut self, (mx, my): (f32, f32)) {
        let hit = self
            .hits
            .iter()
            .rev()
            .find(|([x, y, w, h], _)| mx >= *x && mx < x + w && my >= *y && my < y + h)
            .map(|(_, h)| *h);
        match hit {
            Some(Hit::Field(f)) => self.focus = Some(f),
            Some(Hit::Btn(i)) => {
                if let Some(a) = self.buttons.get(i).cloned() {
                    self.act(a);
                }
            }
            None => {}
        }
    }

    fn draw(&mut self) {
        let ask = self.session.then(|| self.safe.next_ask()).flatten();
        if self.asked.as_ref().map(|(a, _)| a) != ask.as_ref() {
            self.asked = ask.map(|a| (a, Instant::now()));
        }
        let (Some(window), Some(surface)) = (self.window.clone(), self.surface.as_mut()) else {
            return;
        };
        let size = window.inner_size();
        let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) else {
            return;
        };
        if surface.resize(w, h).is_err() {
            return;
        }
        let Ok(mut buffer) = surface.buffer_mut() else {
            return;
        };
        let s = window.scale_factor() as f32;
        let (lw, lh) = (size.width as f32 / s, size.height as f32 / s);
        let mut hits = Vec::new();
        let mut buttons = Vec::new();
        // The message line's width: up to the bottom-row buttons, if any.
        let mut ticker_w = lw - 64.0;
        buffer.fill(PAGE);
        {
            let mut p = Paint {
                buf: &mut buffer,
                w: size.width as usize,
                h: size.height as usize,
                s,
                fonts: &mut self.fonts,
                hits: &mut hits,
                buttons: &mut buttons,
            };
            p.flaps(32.0, 24.0, 30.0, 44.0, 4.0, "SMOKESCREEN", WHITE);
            // Nothing about the vault shows until you type your passphrase in
            // this window, even when the safe is unlocked for programs.
            let unlocked = self.session && self.safe.is_unlocked();
            let status = if unlocked { "UNLOCKED" } else { "LOCKED" };
            let sw = p.width(false, 13.0, 2.2, status);
            p.text(
                false,
                13.0,
                2.2,
                lw - 32.0 - sw,
                30.0,
                if unlocked { WHITE } else { LIGHT },
                status,
            );
            let count = if unlocked {
                format!("{:03}", self.rows.len())
            } else {
                "   ".to_string()
            };
            p.flaps(
                lw - 32.0 - 3.0 * 26.0 - 50.0,
                46.0,
                22.0,
                30.0,
                4.0,
                &count,
                WHITE,
            );
            p.label(lw - 32.0 - 40.0, 54.0, "KEYS");

            match self.screen {
                Screen::Setup | Screen::Locked => {
                    let setup = matches!(self.screen, Screen::Setup);
                    let (bx, by, bw, bh) = (
                        (lw - 520.0) / 2.0,
                        120.0,
                        520.0,
                        if setup { 300.0 } else { 240.0 },
                    );
                    p.rect(bx - 6.0, by - 6.0, bw + 12.0, bh + 12.0, 0x1b1d20);
                    p.rect(bx, by, bw, bh, BOARD);
                    let mut y = by + 28.0;
                    let heading = if setup {
                        "NEW VAULT".to_string()
                    } else if let Some((a, n)) = &self.pending {
                        format!("{} {n}", if a.is_empty() { "OPEN" } else { a.as_str() })
                            .to_ascii_uppercase()
                    } else if !self.reason.is_empty() {
                        self.reason.clone()
                    } else {
                        "UNLOCK".to_string()
                    };
                    let heading = p.fit(false, 20.0, 2.6, bw - 56.0, &heading);
                    p.text(false, 20.0, 2.6, bx + 28.0, y, WHITE, &heading);
                    y += 48.0;
                    if setup {
                        p.label(bx + 28.0, y, "NEW PASSPHRASE");
                        let t = self.fields.get(&F::NewPass).cloned().unwrap_or_default();
                        p.field(
                            bx + 28.0,
                            y + 20.0,
                            bw - 56.0,
                            44.0,
                            F::NewPass,
                            &t,
                            true,
                            self.focus == Some(F::NewPass),
                        );
                        y += 80.0;
                        p.label(bx + 28.0, y, "AGAIN");
                        let t = self.fields.get(&F::Again).cloned().unwrap_or_default();
                        p.field(
                            bx + 28.0,
                            y + 20.0,
                            bw - 56.0,
                            44.0,
                            F::Again,
                            &t,
                            true,
                            self.focus == Some(F::Again),
                        );
                        y += 84.0;
                        p.button(
                            bx + bw - 28.0 - 140.0,
                            y - 4.0,
                            140.0,
                            40.0,
                            if self.busy.is_some() {
                                "CREATING"
                            } else {
                                "CREATE"
                            },
                            if self.busy.is_some() { 0 } else { 1 },
                            A::Create,
                        );
                    } else {
                        p.label(bx + 28.0, y, "PASSPHRASE");
                        let t = self.fields.get(&F::Pass).cloned().unwrap_or_default();
                        p.field(
                            bx + 28.0,
                            y + 20.0,
                            bw - 56.0,
                            44.0,
                            F::Pass,
                            &t,
                            true,
                            self.focus == Some(F::Pass),
                        );
                        y += 84.0;
                        p.button(
                            bx + bw - 28.0 - 140.0,
                            y,
                            140.0,
                            40.0,
                            if self.busy.is_some() {
                                "UNLOCKING"
                            } else {
                                "UNLOCK"
                            },
                            if self.busy.is_some() { 0 } else { 1 },
                            A::Unlock,
                        );
                        p.button(
                            bx + bw - 28.0 - 140.0 - 12.0 - 120.0,
                            y,
                            120.0,
                            40.0,
                            "CLOSE",
                            0,
                            A::Close,
                        );
                    }
                }
                Screen::Board => {
                    let (bx, by) = (32.0, 96.0);
                    let bw = lw - 64.0;
                    let bh = lh - by - 176.0;
                    p.rect(bx - 6.0, by - 6.0, bw + 12.0, bh + 12.0, 0x1b1d20);
                    p.rect(bx, by, bw, bh, BOARD);
                    let name_w = (bw * 0.34).max(240.0);
                    let sites_x = bx + 24.0 + name_w + 16.0;
                    let upd_x = bx + bw - 24.0 - 330.0 - 110.0;
                    let act_x = bx + bw - 24.0 - 330.0;
                    p.label(bx + 24.0, by + 18.0, "NAME");
                    p.label(sites_x, by + 18.0, "SITES");
                    p.label(upd_x, by + 18.0, "UPDATED");
                    p.rect(bx + 24.0, by + 42.0, bw - 48.0, 1.0, RULE);
                    let mut y = by + 52.0;
                    let bottom = by + bh - 12.0;
                    let rows = self.rows.clone();
                    if rows.is_empty() {
                        p.text(false, 18.0, 3.0, bx + 24.0, y + 12.0, MID, "NO KEYS");
                    }
                    let mut shown = 0;
                    for r in rows.iter().skip(self.scroll) {
                        let open = self
                            .revealed
                            .as_ref()
                            .filter(|x| x.0 == r.name)
                            .map(|x| x.1.clone());
                        let editing = match &self.edit {
                            Some(Edit::Rotate(n) | Edit::Sites(n) | Edit::Delete(n))
                                if *n == r.name =>
                            {
                                self.edit.clone()
                            }
                            _ => None,
                        };
                        let value_lines: Vec<String> = open
                            .as_ref()
                            .map(|v| wrap(v, ((bw - 48.0) / 9.6) as usize))
                            .unwrap_or_default();
                        let extra = if !value_lines.is_empty() {
                            12.0 + value_lines.len() as f32 * 22.0
                        } else if matches!(editing, Some(Edit::Rotate(_) | Edit::Sites(_))) {
                            56.0
                        } else {
                            0.0
                        };
                        if y + 44.0 + extra > bottom {
                            break;
                        }
                        let name = p.fit(false, 18.0, 2.4, name_w, &r.name);
                        let (bg_top, bg) = if open.is_some() {
                            (OPEN_TOP, OPEN)
                        } else {
                            (0x111214, 0x0e0f10)
                        };
                        p.rect(bx + 20.0, y + 6.0, name_w + 8.0, 15.0, bg_top);
                        p.rect(bx + 20.0, y + 21.0, name_w + 8.0, 15.0, bg);
                        p.text(false, 18.0, 2.4, bx + 24.0, y + 11.0, WHITE, &name);
                        let sites = if r.tampered {
                            "CHANGED OUTSIDE SMK".to_string()
                        } else if r.sites.is_empty() {
                            "NO SITE - NEVER SENT".to_string()
                        } else {
                            [r.sites.clone(), r.spots.clone()].concat().join("  ")
                        };
                        let sites = p.fit(true, 13.0, 0.0, upd_x - sites_x - 16.0, &sites);
                        p.text(
                            true,
                            13.0,
                            0.0,
                            sites_x,
                            y + 14.0,
                            if r.tampered || r.sites.is_empty() {
                                ACCENT
                            } else {
                                LIGHT
                            },
                            &sites,
                        );
                        p.text(false, 16.0, 1.2, upd_x, y + 12.0, WHITE, &r.updated);
                        let n = r.name.clone();
                        match &editing {
                            Some(Edit::Delete(_)) => {
                                p.button(
                                    act_x + 330.0 - 110.0 - 8.0 - 110.0,
                                    y + 6.0,
                                    110.0,
                                    32.0,
                                    "CANCEL",
                                    0,
                                    A::Cancel,
                                );
                                p.button(
                                    act_x + 330.0 - 110.0,
                                    y + 6.0,
                                    110.0,
                                    32.0,
                                    "CONFIRM",
                                    2,
                                    A::Save,
                                );
                            }
                            _ if open.is_some() => {
                                p.button(
                                    act_x + 330.0 - 96.0,
                                    y + 6.0,
                                    96.0,
                                    32.0,
                                    "HIDE",
                                    0,
                                    A::Hide,
                                );
                            }
                            _ => {
                                if !r.tampered {
                                    p.button(
                                        act_x,
                                        y + 6.0,
                                        84.0,
                                        32.0,
                                        "REVEAL",
                                        0,
                                        A::Reveal(n.clone()),
                                    );
                                    p.button(
                                        act_x + 88.0,
                                        y + 6.0,
                                        84.0,
                                        32.0,
                                        "ROTATE",
                                        0,
                                        A::Rotate(n.clone()),
                                    );
                                }
                                p.button(
                                    act_x + 176.0,
                                    y + 6.0,
                                    70.0,
                                    32.0,
                                    "SITES",
                                    0,
                                    A::Sites(n.clone()),
                                );
                                p.button(
                                    act_x + 250.0,
                                    y + 6.0,
                                    80.0,
                                    32.0,
                                    "DELETE",
                                    0,
                                    A::Delete(n.clone()),
                                );
                            }
                        }
                        y += 44.0;
                        if !value_lines.is_empty() {
                            for (i, line) in value_lines.iter().enumerate() {
                                let lw2 = p.width(true, 15.0, 0.0, line) + 16.0;
                                p.rect(bx + 20.0, y + 4.0 + i as f32 * 22.0, lw2, 11.0, OPEN_TOP);
                                p.rect(bx + 20.0, y + 15.0 + i as f32 * 22.0, lw2, 11.0, OPEN);
                                p.text(
                                    true,
                                    15.0,
                                    0.0,
                                    bx + 28.0,
                                    y + 6.0 + i as f32 * 22.0,
                                    WHITE,
                                    line,
                                );
                            }
                            y += extra;
                        }
                        if let Some(Edit::Rotate(_) | Edit::Sites(_)) = &editing {
                            let rot = matches!(editing, Some(Edit::Rotate(_)));
                            let t = self.fields.get(&F::Edit).cloned().unwrap_or_default();
                            p.label(bx + 24.0, y + 2.0, if rot { "NEW VALUE" } else { "SITES" });
                            p.field(
                                bx + 120.0,
                                y - 6.0,
                                bw - 120.0 - 24.0 - 240.0,
                                40.0,
                                F::Edit,
                                &t,
                                rot && !self.show_value,
                                self.focus == Some(F::Edit),
                            );
                            p.button(
                                bx + bw - 24.0 - 230.0,
                                y - 6.0,
                                110.0,
                                40.0,
                                "CANCEL",
                                0,
                                A::Cancel,
                            );
                            p.button(
                                bx + bw - 24.0 - 110.0,
                                y - 6.0,
                                110.0,
                                40.0,
                                "SAVE",
                                1,
                                A::Save,
                            );
                            y += extra;
                        }
                        p.rect(bx + 24.0, y, bw - 48.0, 1.0, RULE);
                        y += 4.0;
                        shown += 1;
                    }
                    self.visible_rows = shown;

                    // Entry bar
                    let ey = lh - 148.0;
                    if let Some(Edit::Passphrase) = &self.edit {
                        let fw = (bw - 300.0) / 2.0;
                        p.label(bx, ey, "NEW PASSPHRASE");
                        let t = self.fields.get(&F::NewPass).cloned().unwrap_or_default();
                        p.field(
                            bx,
                            ey + 20.0,
                            fw,
                            44.0,
                            F::NewPass,
                            &t,
                            true,
                            self.focus == Some(F::NewPass),
                        );
                        p.label(bx + fw + 12.0, ey, "AGAIN");
                        let t = self.fields.get(&F::Again).cloned().unwrap_or_default();
                        p.field(
                            bx + fw + 12.0,
                            ey + 20.0,
                            fw,
                            44.0,
                            F::Again,
                            &t,
                            true,
                            self.focus == Some(F::Again),
                        );
                        p.button(
                            bx + bw - 270.0,
                            ey + 20.0,
                            120.0,
                            44.0,
                            "CANCEL",
                            0,
                            A::Cancel,
                        );
                        let (label, kind) = if self.busy.is_some() {
                            ("SAVING", 0)
                        } else {
                            ("SAVE", 1)
                        };
                        p.button(
                            bx + bw - 140.0,
                            ey + 20.0,
                            140.0,
                            44.0,
                            label,
                            kind,
                            A::Save,
                        );
                    } else {
                        let nw = 260.0;
                        let sw2 = 240.0;
                        let vw = bw - nw - sw2 - 120.0 - 36.0;
                        p.label(bx, ey, "NAME");
                        let t = self.fields.get(&F::Name).cloned().unwrap_or_default();
                        p.field(
                            bx,
                            ey + 20.0,
                            nw,
                            44.0,
                            F::Name,
                            &t,
                            false,
                            self.focus == Some(F::Name),
                        );
                        p.label(bx + nw + 12.0, ey, "VALUE");
                        let t = self.fields.get(&F::Value).cloned().unwrap_or_default();
                        p.field(
                            bx + nw + 12.0,
                            ey + 20.0,
                            vw,
                            44.0,
                            F::Value,
                            &t,
                            !self.show_value,
                            self.focus == Some(F::Value),
                        );
                        p.button(
                            bx + nw + 12.0 + vw - 70.0,
                            ey + 27.0,
                            62.0,
                            30.0,
                            if self.show_value { "HIDE" } else { "SHOW" },
                            0,
                            A::ShowValue,
                        );
                        p.label(bx + nw + vw + 24.0, ey, "SITES");
                        let t = self.fields.get(&F::Sites).cloned().unwrap_or_default();
                        p.field(
                            bx + nw + vw + 24.0,
                            ey + 20.0,
                            sw2,
                            44.0,
                            F::Sites,
                            &t,
                            false,
                            self.focus == Some(F::Sites),
                        );
                        p.button(bx + bw - 120.0, ey + 20.0, 120.0, 44.0, "ADD", 1, A::Add);
                    }
                    p.button(
                        lw - 32.0 - 3.0 * 26.0 - 50.0 - 24.0 - 240.0,
                        40.0,
                        240.0,
                        40.0,
                        "CERTIFICATES",
                        0,
                        A::Certs,
                    );
                    let fy = lh - 64.0;
                    let mut x = bx + bw;
                    for (label, a, wdt) in [
                        ("PAUSE ALL KEYS", A::Pause, 190.0),
                        ("LOCK AND CLOSE", A::Close, 190.0),
                        ("LOCK", A::Lock, 90.0),
                        ("PASSPHRASE", A::Passphrase, 150.0),
                    ] {
                        x -= wdt;
                        p.button(x, fy, wdt, 40.0, label, 0, a);
                        x -= 10.0;
                    }
                    ticker_w = x - 32.0 - 30.0;
                }
            }
            // Ticker
            let (msg, err) = self.message.clone();
            if !msg.is_empty() {
                let my = lh - 60.0;
                let msg = p.fit(false, 15.0, 2.0, ticker_w.max(80.0), &msg);
                let tw = p.width(false, 15.0, 2.0, &msg) + 20.0;
                p.rect(32.0, my, tw, 16.0, if err { OPEN_TOP } else { CELL_TOP });
                p.rect(32.0, my + 16.0, tw, 16.0, if err { OPEN } else { CELL });
                p.text(false, 15.0, 2.0, 42.0, my + 8.0, WHITE, &msg);
            }
            if let Some(Edit::Certs {
                certs,
                old_in_windows,
            }) = self.edit.clone()
            {
                // A pop-up over the window: only its own buttons work.
                p.hits.clear();
                p.buttons.clear();
                p.dim();
                let mw = (lw - 96.0).min(820.0);
                let (mx, my) = ((lw - mw) / 2.0, 56.0);
                let mh = lh - 112.0;
                p.rect(mx - 6.0, my - 6.0, mw + 12.0, mh + 12.0, 0x1b1d20);
                p.rect(mx, my, mw, mh, BOARD);
                p.frame(mx, my, mw, mh, EDGE);
                p.text(
                    false,
                    22.0,
                    4.0,
                    mx + 28.0,
                    my + 24.0,
                    WHITE,
                    "CERTIFICATES",
                );
                let date_w = 120.0;
                let btn_w = 100.0;
                let right = mx + mw - 28.0 - 16.0; // room for the scrollbar
                let btn_x = right - btn_w;
                let renew_x = btn_x - 20.0 - date_w;
                let made_x = renew_x - date_w;
                let top = my + 76.0;
                p.label(mx + 28.0, top, "DOMAIN");
                p.label(made_x, top, "MADE");
                p.label(renew_x, top, "RENEWS");
                p.rect(mx + 28.0, top + 24.0, right - (mx + 28.0), 1.0, RULE);
                let dom_w = made_x - (mx + 28.0) - 20.0;
                let list_top = top + 34.0;
                let list_bottom = my + mh - 92.0;
                let mut y = list_top;
                if certs.is_empty() {
                    p.text(false, 16.0, 1.2, mx + 28.0, y + 8.0, MID, "NONE YET");
                }
                let mut shown = 0;
                for (domains, made, renews) in certs.iter().skip(self.cert_scroll) {
                    let lines = wrap_words(&mut p, domains, dom_w);
                    let row_h = (lines.len() as f32 * 24.0 + 20.0).max(54.0);
                    if y + row_h > list_bottom && shown > 0 {
                        break;
                    }
                    let ty = y + (row_h - lines.len() as f32 * 24.0) / 2.0 + 2.0;
                    for (i, line) in lines.iter().enumerate() {
                        p.text(
                            false,
                            16.0,
                            1.2,
                            mx + 28.0,
                            ty + i as f32 * 24.0,
                            WHITE,
                            line,
                        );
                    }
                    let made = if *made == 0 {
                        "-".to_string()
                    } else {
                        vault::date(*made)
                    };
                    p.text(false, 16.0, 1.2, made_x, ty, LIGHT, &made);
                    p.text(false, 16.0, 1.2, renew_x, ty, LIGHT, &vault::date(*renews));
                    p.button(
                        btn_x,
                        y + (row_h - 34.0) / 2.0,
                        btn_w,
                        34.0,
                        "RENEW",
                        0,
                        A::RenewCert(domains[0].clone()),
                    );
                    y += row_h;
                    p.rect(mx + 28.0, y, right - (mx + 28.0), 1.0, RULE);
                    shown += 1;
                }
                self.cert_rows_shown = shown;
                // Scrollbar, when they don't all fit (mouse wheel scrolls).
                if shown < certs.len() {
                    let track_x = mx + mw - 28.0 - 4.0;
                    let track_h = list_bottom - list_top;
                    p.rect(track_x, list_top, 4.0, track_h, RULE);
                    let n = certs.len() as f32;
                    let th = (track_h * shown as f32 / n).max(24.0);
                    let ty = list_top
                        + (track_h - th) * self.cert_scroll as f32 / (n - shown as f32).max(1.0);
                    p.rect(track_x, ty, 4.0, th, LIGHT);
                }
                let by = my + mh - 72.0;
                let mut x = mx + mw - 28.0 - 160.0;
                p.button(x, by, 160.0, 44.0, "RENEW ALL", 1, A::Save);
                x -= 130.0;
                p.button(x, by, 120.0, 44.0, "CLOSE", 0, A::Cancel);
                if old_in_windows > 0 {
                    x -= 280.0;
                    p.button(
                        x,
                        by,
                        270.0,
                        44.0,
                        "REMOVE OLD FROM WINDOWS",
                        0,
                        A::RemoveOldCerts,
                    );
                }
                let (msg, err) = self.message.clone();
                if !msg.is_empty() && x - (mx + 28.0) > 120.0 {
                    let msg = p.fit(false, 15.0, 2.0, x - (mx + 28.0) - 40.0, &msg);
                    let tw = p.width(false, 15.0, 2.0, &msg) + 20.0;
                    p.rect(
                        mx + 28.0,
                        by + 6.0,
                        tw,
                        16.0,
                        if err { OPEN_TOP } else { CELL_TOP },
                    );
                    p.rect(
                        mx + 28.0,
                        by + 22.0,
                        tw,
                        16.0,
                        if err { OPEN } else { CELL },
                    );
                    p.text(false, 15.0, 2.0, mx + 38.0, by + 14.0, WHITE, &msg);
                }
            }
            if let Some((ask, _)) = self.asked.clone() {
                p.hits.clear();
                p.buttons.clear();
                p.dim();
                let mw = (lw - 96.0).min(720.0);
                let (tx, tw) = ((lw - mw) / 2.0 + 28.0, mw - 56.0);
                // Never cut off: the whole place is what you decide on.
                let texts = [
                    ("KEY", ask.name.clone()),
                    ("SITE", ask.host.clone()),
                    ("PLACE", spots::describe(&ask.spot)),
                ]
                .map(|(label, t)| (label, wrap(&t, (tw / 9.6) as usize)));
                let n: usize = texts.iter().map(|(_, lines)| lines.len()).sum();
                let mh = 314.0 + n as f32 * 22.0;
                let my = ((lh - mh) / 2.0).max(8.0);
                p.rect(tx - 34.0, my - 6.0, mw + 12.0, mh + 12.0, 0x1b1d20);
                p.rect(tx - 28.0, my, mw, mh, BOARD);
                p.frame(tx - 28.0, my, mw, mh, EDGE);
                let mut y = my + 24.0;
                p.text(false, 22.0, 4.0, tx, y, WHITE, "NEW PLACE FOR A KEY");
                y += 50.0;
                for (label, lines) in texts {
                    p.label(tx, y, label);
                    y += 18.0;
                    for line in &lines {
                        p.text(true, 15.0, 0.0, tx, y, WHITE, line);
                        y += 22.0;
                    }
                    y += 12.0;
                }
                for line in [
                    "Were you or your agent just setting this key up? If not, deny.",
                    "Agents can get this wrong. If the header or URL above doesn't look",
                    "like a place for a key, deny and have your agent double-check the",
                    "site's docs.",
                ] {
                    p.text(true, 13.0, 0.0, tx, y, LIGHT, line);
                    y += 20.0;
                }
                let by = my + mh - 60.0;
                let bx = tx + tw - 130.0;
                let no = A::Answer(ask.clone(), false);
                p.button(bx - 140.0, by, 130.0, 44.0, "DENY", 0, no);
                p.button(bx, by, 130.0, 44.0, "ALLOW", 1, A::Answer(ask, true));
            }
        }
        self.hits = hits;
        self.buttons = buttons;
        if cfg!(feature = "e2e") {
            save_frame(&buffer, size.width, size.height);
        }
        let _ = buffer.present();
    }
}

/// Test builds only (SMK_E2E_FRAME=path): save each drawn frame, so tests can
/// read the window without it being on screen. Never in a release build.
fn save_frame(pixels: &[u32], w: u32, h: u32) {
    if !cfg!(feature = "e2e") {
        return;
    }
    let Some(path) = std::env::var_os("SMK_E2E_FRAME") else {
        return;
    };
    let mut out = format!("{w} {h}\n").into_bytes();
    out.reserve(pixels.len() * 4);
    for p in pixels {
        out.extend_from_slice(&p.to_le_bytes());
    }
    let path = std::path::PathBuf::from(path);
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, out).is_ok() {
        // Replacing fails while something (a test reading it, antivirus) has
        // the old file open: try again briefly.
        for _ in 0..20 {
            if std::fs::rename(&tmp, &path).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Domains as lines no wider than `max`, breaking only between domains (a
/// domain longer than a line gets a line of its own). Never cut off.
fn wrap_words(p: &mut Paint, domains: &[String], max: f32) -> Vec<String> {
    let mut lines = vec![String::new()];
    for (i, d) in domains.iter().enumerate() {
        let piece = d.to_uppercase() + if i + 1 < domains.len() { "," } else { "" };
        let last = lines.last_mut().unwrap();
        let candidate = if last.is_empty() {
            piece.clone()
        } else {
            format!("{last} {piece}")
        };
        if last.is_empty() || p.width(false, 16.0, 1.2, &candidate) <= max {
            *last = candidate;
        } else {
            lines.push(piece);
        }
    }
    lines
}

fn wrap(v: &str, width: usize) -> Vec<String> {
    let width = width.max(16);
    let mut out = Vec::new();
    for line in v.split('\n') {
        let chars: Vec<char> = line.chars().collect();
        if chars.is_empty() {
            out.push(String::new());
        }
        for c in chars.chunks(width) {
            out.push(c.iter().collect());
        }
    }
    out
}

impl ApplicationHandler<UiEvent> for App {
    fn resumed(&mut self, _el: &ActiveEventLoop) {}

    fn user_event(&mut self, el: &ActiveEventLoop, ev: UiEvent) {
        match ev {
            UiEvent::Open { action, name } => {
                if !Vault::exists() {
                    self.screen = Screen::Setup;
                    self.focus = Some(F::NewPass);
                } else if self.session {
                    // A request from outside while you are unlocked never starts an
                    // edit by itself: it only brings the key into view.
                    self.load_rows();
                    if let Some(i) = self.rows.iter().position(|r| r.name == name) {
                        self.show_row(i);
                    }
                    if action == "reveal" {
                        self.act(A::Reveal(name));
                    } else if !action.is_empty() {
                        self.say(format!("{action} {name}?"), false);
                    }
                } else {
                    self.screen = Screen::Locked;
                    self.focus = Some(F::Pass);
                    self.pending =
                        (!action.is_empty() || !name.is_empty()).then_some((action, name));
                }
                self.show(el);
            }
            UiEvent::Prompt { reason } => {
                if !self.session && Vault::exists() {
                    self.screen = Screen::Locked;
                    self.focus = Some(F::Pass);
                    self.reason = reason;
                    self.show(el);
                } else if let Some(w) = &self.window {
                    // Already open: a new question shows by itself.
                    w.request_redraw();
                }
            }
            UiEvent::Tick => {}
            UiEvent::Passed(what, result) => {
                self.passed(what, result);
                if let Some(w) = &self.window {
                    w.request_redraw();
                }
            }
            UiEvent::Unlocked => {
                // Only the request to unlock is answered: anything else you
                // opened the window for still waits for you there.
                if !self.session && self.pending.is_none() && self.busy.is_none() {
                    self.hide();
                }
            }
            UiEvent::Changed => {
                if self.session {
                    self.load_rows();
                    if let Some(w) = &self.window {
                        w.request_redraw();
                    }
                }
            }
        }
    }

    fn window_event(&mut self, _el: &ActiveEventLoop, _id: WindowId, ev: WindowEvent) {
        match ev {
            WindowEvent::CloseRequested => self.hide(),
            WindowEvent::RedrawRequested => self.draw(),
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                if let Some(w) = &self.window {
                    w.request_redraw();
                }
            }
            WindowEvent::ModifiersChanged(m) => self.mods = m.state(),
            WindowEvent::CursorMoved { position, .. } => {
                let s = self
                    .window
                    .as_ref()
                    .map(|w| w.scale_factor())
                    .unwrap_or(1.0);
                self.mouse = ((position.x / s) as f32, (position.y / s) as f32);
            }
            WindowEvent::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => {
                if is_synthetic || event.state != ElementState::Pressed {
                    return;
                }
                if gated() {
                    // Held until the matching press from a physical keyboard shows
                    // up in raw input. Keys sent or posted by software never do.
                    self.pend_keys.push((event, Instant::now()));
                    self.pair();
                } else {
                    self.accept_key(&event);
                }
            }
            WindowEvent::MouseInput {
                state: ElementState::Pressed,
                button: MouseButton::Left,
                ..
            } => {
                if !gated() {
                    self.accept_click(self.mouse);
                    return;
                }
                // Use where the real pointer is, not where messages said it was.
                let s = self
                    .window
                    .as_ref()
                    .map(|w| w.scale_factor())
                    .unwrap_or(1.0);
                let at = platform::cursor_in_window(self.hwnd)
                    .map(|(x, y)| ((x / s) as f32, (y / s) as f32))
                    .unwrap_or(self.mouse);
                if platform::input_from_person() {
                    self.accept_click(at);
                } else {
                    self.pend_clicks.push((at, Instant::now()));
                    self.pair();
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let dy = match delta {
                    MouseScrollDelta::LineDelta(_, y) => y,
                    MouseScrollDelta::PixelDelta(p) => (p.y / 40.0) as f32,
                };
                if let Some(Edit::Certs { certs, .. }) = &self.edit {
                    // One row per notch of the wheel.
                    let steps = (dy.abs().round() as usize).max(1);
                    let last = certs.len().saturating_sub(self.cert_rows_shown.max(1));
                    self.cert_scroll = if dy < 0.0 {
                        (self.cert_scroll + steps).min(last)
                    } else {
                        self.cert_scroll.saturating_sub(steps)
                    };
                } else if dy < 0.0 && self.scroll + 1 < self.rows.len() {
                    self.scroll += 1;
                } else if dy > 0.0 && self.scroll > 0 {
                    self.scroll -= 1;
                }
                if let Some(w) = &self.window {
                    w.request_redraw();
                }
            }
            _ => {}
        }
    }

    fn device_event(&mut self, _el: &ActiveEventLoop, id: DeviceId, ev: DeviceEvent) {
        if !gated() || !platform::is_physical_device(&id) {
            return;
        }
        match ev {
            DeviceEvent::Key(RawKeyEvent {
                physical_key,
                state,
            }) => {
                let down = state == ElementState::Pressed;
                match physical_key {
                    PhysicalKey::Code(KeyCode::ControlLeft | KeyCode::ControlRight) => {
                        self.hw_ctrl = down
                    }
                    PhysicalKey::Code(KeyCode::ShiftLeft | KeyCode::ShiftRight) => {
                        self.hw_shift = down
                    }
                    _ => {}
                }
                if down {
                    self.hw_keys.push((physical_key, Instant::now()));
                }
            }
            DeviceEvent::Button {
                state: ElementState::Pressed,
                ..
            } => self.hw_clicks.push(Instant::now()),
            _ => return,
        }
        self.pair();
    }

    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        let mut next: Option<Instant> = None;
        // Status messages clear themselves: 5 s, or 9 s for errors.
        if !self.message.0.is_empty() {
            let keep = Duration::from_secs(if self.message.1 { 9 } else { 5 });
            if self.message_at.elapsed() >= keep {
                self.message = (String::new(), false);
                if let Some(w) = &self.window {
                    w.request_redraw();
                }
            } else {
                next = Some(self.message_at + keep);
            }
        }
        if let Some((_, _, t)) = &self.revealed {
            if t.elapsed() >= reveal_for() {
                self.revealed = None;
                if let Some(w) = &self.window {
                    w.request_redraw();
                }
            } else {
                next = Some(*t + reveal_for());
            }
        }
        if self.session {
            if self.last_input.elapsed() >= session_idle() {
                self.end_session();
                self.say("SESSION ENDED", false);
                if let Some(w) = &self.window {
                    w.request_redraw();
                }
            } else {
                let t = self.last_input + session_idle();
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        el.set_control_flow(match next {
            Some(t) => ControlFlow::WaitUntil(t),
            None => ControlFlow::Wait,
        });
    }
}

/// The app icon: one accent split-flap card on a dark tile, drawn at `n`
/// pixels with 4x4 supersampling so it stays crisp from 16 to 256.
fn app_icon(n: u32) -> Option<winit::window::Icon> {
    fn rounded(u: f32, v: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> bool {
        if u < x0 || u > x1 || v < y0 || v > y1 {
            return false;
        }
        let cx = u.clamp(x0 + r, x1 - r);
        let cy = v.clamp(y0 + r, y1 - r);
        (u - cx).powi(2) + (v - cy).powi(2) <= r * r
    }
    fn color(u: f32, v: f32) -> Option<u32> {
        if !rounded(u, v, 0.0, 0.0, 1.0, 1.0, 0.2) {
            return None;
        }
        if !rounded(u, v, 0.03, 0.03, 0.97, 0.97, 0.18) {
            return Some(0x3a3d42);
        }
        if rounded(u, v, 0.18, 0.18, 0.82, 0.82, 0.09) {
            return Some(if (v - 0.5).abs() < 0.028 {
                0x0b0b0c
            } else if v < 0.5 {
                0xf6025e
            } else {
                0xd10250
            });
        }
        if (v - 0.5).abs() < 0.05 && ((0.11..0.18).contains(&u) || (0.82..0.89).contains(&u)) {
            return Some(0x3a3d42);
        }
        Some(0x151618)
    }
    const SS: u32 = 4;
    let mut rgba = Vec::with_capacity((n * n * 4) as usize);
    for y in 0..n {
        for x in 0..n {
            let (mut r, mut g, mut b, mut hits) = (0u32, 0u32, 0u32, 0u32);
            for j in 0..SS {
                for i in 0..SS {
                    let u = (x as f32 + (i as f32 + 0.5) / SS as f32) / n as f32;
                    let v = (y as f32 + (j as f32 + 0.5) / SS as f32) / n as f32;
                    if let Some(c) = color(u, v) {
                        r += c >> 16;
                        g += (c >> 8) & 0xff;
                        b += c & 0xff;
                        hits += 1;
                    }
                }
            }
            if hits == 0 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let a = hits * 255 / (SS * SS);
                rgba.extend_from_slice(&[
                    (r / hits) as u8,
                    (g / hits) as u8,
                    (b / hits) as u8,
                    a as u8,
                ]);
            }
        }
    }
    winit::window::Icon::from_rgba(rgba, n, n).ok()
}
