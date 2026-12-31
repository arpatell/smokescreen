//! Everything that differs between Windows, macOS and Linux.

use crate::vault::{Result, home};
use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 47321;

pub fn port() -> u16 {
    std::env::var("SMOKESCREEN_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(DEFAULT_PORT)
}

/// Tests (and people who only want the files) can keep smk from changing the
/// user's global environment and login items.
pub fn touch_global() -> bool {
    std::env::var_os("SMOKESCREEN_NO_GLOBAL").is_none_or(|v| v.is_empty())
}

pub fn ca_path() -> PathBuf {
    home().join("ca.pem")
}

/// One file per local certificate authority, named by its first domain.
pub fn ca_dir() -> PathBuf {
    home().join("ca")
}

/// Stop trusting every authority smk made (uninstall).
pub fn untrust_ca() {
    for hash in trusted_smk_certs() {
        untrust_hash(&hash);
    }
}

#[cfg(all(test, windows))]
fn sha1_hex(der: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Where smk's curl settings live (CURL_HOME), so Windows curl uses smk's bundle.
pub fn curl_home() -> PathBuf {
    home().join("curl")
}

pub fn bundle_path() -> PathBuf {
    home().join("ca-bundle.pem")
}

/// The variables every program should see, besides one placeholder per key.
pub fn proxy_vars() -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{}", port());
    let bundle = bundle_path().display().to_string();
    vec![
        ("HTTPS_PROXY".into(), proxy),
        ("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()),
        ("NODE_USE_ENV_PROXY".into(), "1".into()),
        ("SSL_CERT_FILE".into(), bundle.clone()),
        ("REQUESTS_CA_BUNDLE".into(), bundle.clone()),
        ("CURL_CA_BUNDLE".into(), bundle),
        ("CURL_HOME".into(), curl_home().display().to_string()),
        (
            "NODE_EXTRA_CA_CERTS".into(),
            ca_path().display().to_string(),
        ),
    ]
}

/// Lock this process so other programs running as the same user cannot read
/// or change its memory, inject code, debug it or take it over. Shutting it
/// down stays allowed. Call before anything secret is loaded.
pub fn lock_process() -> Result<()> {
    no_crash_dumps();
    imp::lock_process(true)
}

/// A crash must never leave a copy of smk's memory (which can hold keys) in
/// a crash dump or error report: on any panic or fault, end at once.
fn no_crash_dumps() {
    std::panic::set_hook(Box::new(|info| {
        // Output piped into something that stopped reading (`smk list |
        // head -1`): not an error, just stop.
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        if msg.starts_with("failed printing to stdout") {
            std::process::exit(0);
        }
        if let Some(at) = info.location() {
            eprintln!("smk: internal error at {}:{}", at.file(), at.line());
        }
        imp::die();
    }));
    imp::no_crash_reports();
}

/// The same lock for the short-lived CLI, minus the default permissions for
/// new objects: a child (the safe) inherits those in its token, and must
/// still be able to open its own token to lock itself.
pub fn lock_cli() -> Result<()> {
    no_crash_dumps();
    imp::lock_process(false)
}

pub use imp::{
    autostart_install, autostart_remove, cursor_in_window, input_from_person, is_physical_device,
    listener_is_genuine, read_hidden, set_global_env, spawn_detached, trusted_smk_certs,
    untrust_hash,
};

/// The line `read_hidden` read, without its line break.
fn typed_line(raw: String) -> Option<zeroize::Zeroizing<String>> {
    let raw = zeroize::Zeroizing::new(raw);
    Some(zeroize::Zeroizing::new(
        raw.trim_end_matches(['\r', '\n']).to_string(),
    ))
}

#[cfg(any(windows, target_os = "macos"))]
pub use imp::exclude_from_capture;

#[cfg(windows)]
pub use imp::{path_add, path_remove};

#[cfg(windows)]
mod imp {
    use super::*;

    /// One line typed in this console, not shown on screen. None: Ctrl+C,
    /// or stdin is not a console (a pipe, a file, an agent's tool).
    pub fn read_hidden() -> Option<zeroize::Zeroizing<String>> {
        use std::sync::atomic::{AtomicU32, Ordering};
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
            SetConsoleCtrlHandler, SetConsoleMode,
        };
        static MODE: AtomicU32 = AtomicU32::new(0);
        // Ctrl+C ends smk as usual, but not with the console left silent.
        unsafe extern "system" fn restore(_: u32) -> i32 {
            unsafe {
                SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), MODE.load(Ordering::SeqCst));
            }
            0
        }
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0;
            if h.is_null() || GetConsoleMode(h, &mut mode) == 0 {
                return None;
            }
            MODE.store(mode, Ordering::SeqCst);
            SetConsoleCtrlHandler(Some(restore), 1);
            SetConsoleMode(h, (mode & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT);
            let mut line = String::new();
            let read = std::io::stdin().read_line(&mut line);
            SetConsoleMode(h, mode);
            SetConsoleCtrlHandler(Some(restore), 0);
            eprintln!();
            read.ok()?;
            typed_line(line)
        }
    }

    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HWND, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
        RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_VM_READ, ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy,
        QueryFullProcessImageNameW, SetProcessMitigationPolicy,
    };
    use windows_sys::Win32::UI::Input::{
        GetCurrentInputMessageSource, IMO_HARDWARE, IMO_SYSTEM, INPUT_MESSAGE_SOURCE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, SetWindowDisplayAffinity,
        WDA_EXCLUDEFROMCAPTURE, WM_SETTINGCHANGE,
    };

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain([0]).collect()
    }

    /// Apply an SDDL DACL to a kernel object (OW = OWNER RIGHTS, which also
    /// takes away the owner's implicit right to rewrite the permissions).
    /// `what` names the object in the error, to tell the steps of the lock apart.
    unsafe fn set_dacl(
        handle: windows_sys::Win32::Foundation::HANDLE,
        sddl: &str,
        what: &str,
    ) -> Result<()> {
        unsafe {
            let (sd, dacl) = parse_sddl(sddl)?;
            let rc = SetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            );
            LocalFree(sd as _);
            if rc != 0 {
                return Err(format!("could not lock the process ({what}: error {rc})"));
            }
        }
        Ok(())
    }

    unsafe fn parse_sddl(sddl: &str) -> Result<(PSECURITY_DESCRIPTOR, *mut ACL)> {
        let w = wide(sddl);
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err("could not build the process lock".into());
            }
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
            Ok((sd, dacl))
        }
    }

    /// A console tool started with no window. The safe has no console, so
    /// without this Windows would open a new terminal window for each one.
    fn quiet(program: &str) -> std::process::Command {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    const THREAD_SDDL: &str = "D:P(A;;0x00100800;;;OW)(A;;0x001FFFFF;;;SY)";

    fn lock_all_threads() -> Result<()> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcessId, OpenThread};
        const WRITE_DAC: u32 = 0x0004_0000;
        const READ_CONTROL: u32 = 0x0002_0000;
        let elevated = is_elevated();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                return Err("could not lock the process (threads)".into());
            }
            let me = GetCurrentProcessId();
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut result = Ok(());
            let mut more = Thread32First(snap, &mut te) != 0;
            while more {
                if te.th32OwnerProcessID == me {
                    // Replacing the permissions can need reading them first.
                    let mut t = OpenThread(WRITE_DAC | READ_CONTROL, 0, te.th32ThreadID);
                    if t.is_null() {
                        t = OpenThread(WRITE_DAC, 0, te.th32ThreadID);
                    }
                    // A thread that exited since the snapshot can't be opened: fine.
                    if !t.is_null() {
                        if let Err(e) =
                            set_dacl(t, THREAD_SDDL, &format!("thread {}", te.th32ThreadID))
                        {
                            // Running elevated (an admin shell, CI runners), Windows can
                            // refuse this for some threads. Ordinary programs, agents
                            // included, can't open an elevated process's threads at all,
                            // and a program that is admin itself can get around smk
                            // anyway: carry on. Not elevated, a failure stops smk.
                            if !elevated {
                                result = Err(e);
                            }
                        }
                        CloseHandle(t);
                    }
                }
                more = Thread32Next(snap, &mut te) != 0;
            }
            CloseHandle(snap);
            result
        }
    }

    /// Is this process running with an elevated (administrator) token?
    fn is_elevated() -> bool {
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::OpenProcessToken;
        unsafe {
            let mut token = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    pub fn lock_process(new_objects: bool) -> Result<()> {
        use windows_sys::Win32::Security::{
            SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TOKEN_QUERY,
            TokenDefaultDacl,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenProcessToken};
        unsafe {
            // The process: you (and anything running as you) keep only the rights
            // to wait for it, query it and terminate it, none of which reach its
            // memory or threads. SYSTEM keeps all. Query information is needed
            // because taskkill asks for it alongside terminate.
            set_dacl(
                GetCurrentProcess(),
                "D:P(A;;0x00101401;;;OW)(A;;0x001FFFFF;;;SY)",
                "process",
            )?;
            let mut token = std::ptr::null_mut();
            if new_objects {
                if OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
                    &mut token,
                ) == 0
                {
                    return Err("could not lock the process (token)".into());
                }
                let (sd, dacl) = parse_sddl("D:(A;;0x00100800;;;OW)(A;;GA;;;SY)")?;
                let info = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
                let ok = SetTokenInformation(
                    token,
                    TokenDefaultDacl,
                    &info as *const TOKEN_DEFAULT_DACL as *const c_void,
                    std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32,
                );
                LocalFree(sd as _);
                CloseHandle(token);
                if ok == 0 {
                    return Err("could not lock the process (default permissions)".into());
                }
            }
            // Threads have their own permissions, and Windows starts some (the
            // loader's worker threads) before main. Lock every thread that
            // exists now; threads made later get the token's default above.
            // Others keep only the rights to wait on them and read basic
            // information: never to suspend them or read or set their registers.
            set_dacl(GetCurrentThread(), THREAD_SDDL, "main thread")?;
            lock_all_threads()?;
            // Refuse global window hooks, AppInit DLLs, IMEs and Winsock LSPs:
            // the ways a same-user program could load code into a GUI process.
            let disable_extension_points: u32 = 1;
            SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                &disable_extension_points as *const u32 as *const c_void,
                4,
            );
            // Load only DLLs signed by Microsoft (smk itself is one static binary).
            let microsoft_signed_only: u32 = 1;
            SetProcessMitigationPolicy(
                ProcessSignaturePolicy,
                &microsoft_signed_only as *const u32 as *const c_void,
                4,
            );
        }
        Ok(())
    }

    /// End this process now. Unlike an abort, this never starts Windows Error
    /// Reporting, so no dump of the process is written.
    pub fn die() -> ! {
        use windows_sys::Win32::System::Threading::TerminateProcess;
        unsafe {
            TerminateProcess(GetCurrentProcess(), 3);
        }
        std::process::exit(3)
    }

    unsafe extern "system" fn on_fault(
        _info: *const windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
    ) -> i32 {
        die()
    }

    /// No error dialog, no Windows Error Reporting (which can save a dump of
    /// the process) for smk, and a fault ends the process at once.
    pub fn no_crash_reports() {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
            SetUnhandledExceptionFilter,
        };
        use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
            SetUnhandledExceptionFilter(Some(on_fault));
            if let Some(name) = std::env::current_exe()
                .ok()
                .and_then(|e| e.file_name().map(|n| n.to_os_string()))
            {
                let wide = wide(&name);
                WerAddExcludedApplication(wide.as_ptr(), 0);
            }
        }
    }

    // Your trusted roots, through Windows' own certificate functions. smk no
    // longer adds its certificates here (Windows would ask about each one);
    // this finds and removes ones an older smk added.
    pub(super) mod roots {
        use windows_sys::Win32::Security::Cryptography::*;

        pub struct Store(HCERTSTORE);
        impl Drop for Store {
            fn drop(&mut self) {
                unsafe { CertCloseStore(self.0, 0) };
            }
        }

        pub fn open() -> Option<Store> {
            open_named("Root")
        }

        pub fn open_named(store: &str) -> Option<Store> {
            let name: Vec<u16> = store.encode_utf16().chain([0]).collect();
            let h = unsafe {
                CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    CERT_SYSTEM_STORE_CURRENT_USER,
                    name.as_ptr() as *const core::ffi::c_void,
                )
            };
            (!h.is_null()).then_some(Store(h))
        }

        fn attr(c: *const CERT_CONTEXT, oid: windows_sys::core::PCSTR) -> String {
            let mut buf = [0u16; 256];
            let n = unsafe {
                CertGetNameStringW(c, CERT_NAME_ATTR_TYPE, 0, oid as _, buf.as_mut_ptr(), 256)
            };
            String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
        }

        fn sha1(c: *const CERT_CONTEXT) -> String {
            let mut buf = [0u8; 20];
            let mut n = 20u32;
            let ok = unsafe {
                CertGetCertificateContextProperty(
                    c,
                    CERT_SHA1_HASH_PROP_ID,
                    buf.as_mut_ptr() as _,
                    &mut n,
                )
            };
            if ok == 0 {
                return String::new();
            }
            buf[..n as usize]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }

        /// (SHA-1, is a Smokescreen authority) of every root.
        pub fn list(s: &Store) -> Vec<(String, bool)> {
            let mut out = Vec::new();
            let mut c = std::ptr::null();
            loop {
                c = unsafe { CertEnumCertificatesInStore(s.0, c) };
                if c.is_null() {
                    break;
                }
                let ours = attr(c, szOID_ORGANIZATION_NAME) == "Smokescreen"
                    && attr(c, szOID_COMMON_NAME).starts_with("Smokescreen local CA");
                out.push((sha1(c), ours));
            }
            out
        }

        /// Windows asks you to confirm (for your trusted roots). Only the tests
        /// add: smk never puts its certificates in the Windows store.
        #[cfg(test)]
        pub fn add(s: &Store, der: &[u8]) -> Result<(), String> {
            unsafe {
                let c = CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    der.as_ptr(),
                    der.len() as u32,
                );
                if c.is_null() {
                    return Err("smk's certificate is damaged".into());
                }
                let ok = CertAddCertificateContextToStore(
                    s.0,
                    c,
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    std::ptr::null_mut(),
                );
                CertFreeCertificateContext(c);
                if ok == 0 {
                    return Err(format!(
                        "Windows did not trust smk's certificate ({})",
                        std::io::Error::last_os_error()
                    ));
                }
            }
            Ok(())
        }

        /// Windows asks you to confirm.
        pub fn remove(s: &Store, hash: &str) -> bool {
            let mut c = std::ptr::null();
            loop {
                c = unsafe { CertEnumCertificatesInStore(s.0, c) };
                if c.is_null() {
                    return false;
                }
                if sha1(c) == hash {
                    unsafe {
                        let dup = CertDuplicateCertificateContext(c);
                        CertFreeCertificateContext(c);
                        return CertDeleteCertificateFromStore(dup) != 0;
                    }
                }
            }
        }
    }

    pub fn untrust_hash(hash: &str) -> bool {
        let Some(s) = roots::open() else {
            return false;
        };
        allow_dialog_to_front();
        roots::remove(&s, hash)
    }

    /// The SHA-1 of every Smokescreen authority in your trusted roots.
    pub fn trusted_smk_certs() -> Vec<String> {
        roots::open()
            .map(|s| {
                roots::list(&s)
                    .into_iter()
                    .filter(|(_, ours)| *ours)
                    .map(|(h, _)| h)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Let Windows' confirmation come to the front instead of opening
    /// behind other windows.
    fn allow_dialog_to_front() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
        unsafe {
            AllowSetForegroundWindow(ASFW_ANY);
        }
    }

    pub fn exclude_from_capture(hwnd: isize) {
        // Test builds can be screenshotted so the tests can read the window.
        if cfg!(feature = "e2e") && std::env::var_os("SMK_E2E_ALLOW_CAPTURE").is_some() {
            return;
        }
        unsafe {
            SetWindowDisplayAffinity(hwnd as HWND, WDA_EXCLUDEFROMCAPTURE);
        }
    }

    /// True when Windows says the input message being handled right now came
    /// from hardware (or its own touch handling). Input sent with SendInput
    /// reads as injected, and messages posted by a program as unknown.
    pub fn input_from_person() -> bool {
        let mut src = INPUT_MESSAGE_SOURCE {
            deviceType: 0,
            originId: 0,
        };
        unsafe {
            GetCurrentInputMessageSource(&mut src) != 0
                && (src.originId == IMO_HARDWARE || src.originId == IMO_SYSTEM)
        }
    }

    /// Raw input from a real device carries that device's handle; input sent by
    /// software carries none, so it has no device path.
    pub fn is_physical_device(id: &winit::event::DeviceId) -> bool {
        use winit::platform::windows::DeviceIdExtWindows;
        id.persistent_identifier().is_some_and(|p| !p.is_empty())
    }

    /// Where the real pointer is, in the window's client pixels.
    pub fn cursor_in_window(hwnd: isize) -> Option<(f64, f64)> {
        use windows_sys::Win32::Foundation::POINT;
        use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
        use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
        if hwnd == 0 {
            return None;
        }
        let mut p = POINT { x: 0, y: 0 };
        unsafe {
            if GetCursorPos(&mut p) == 0 || ScreenToClient(hwnd as HWND, &mut p) == 0 {
                return None;
            }
        }
        Some((p.x as f64, p.y as f64))
    }

    const ENV_KEY: &str = "Environment";
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    fn reg_get(sub: &str, name: &str) -> Option<String> {
        let (sub, name) = (wide(sub), wide(name));
        let mut size = 0u32;
        unsafe {
            if RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ | 4,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            ) != 0
            {
                return None;
            }
            let mut buf = vec![0u16; size as usize / 2 + 1];
            if RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ | 4,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as _,
                &mut size,
            ) != 0
            {
                return None;
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..len]))
        }
    }

    fn reg_set(sub: &str, name: &str, value: Option<&str>) -> Result<()> {
        reg_set_kind(sub, name, value, REG_SZ)
    }

    /// A string value exactly as stored (variables like %USERPROFILE% left
    /// unexpanded) and its type, REG_SZ or REG_EXPAND_SZ.
    fn reg_get_raw(sub: &str, name: &str) -> Option<(String, u32)> {
        const RRF_RT_REG_EXPAND_SZ: u32 = 0x4;
        const RRF_NOEXPAND: u32 = 0x1000_0000;
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let (sub, name) = (wide(sub), wide(name));
        let (mut size, mut kind) = (0u32, 0u32);
        unsafe {
            if RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                name.as_ptr(),
                flags,
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            ) != 0
            {
                return None;
            }
            let mut buf = vec![0u16; size as usize / 2 + 1];
            if RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                name.as_ptr(),
                flags,
                &mut kind,
                buf.as_mut_ptr() as _,
                &mut size,
            ) != 0
            {
                return None;
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some((String::from_utf16_lossy(&buf[..len]), kind))
        }
    }

    fn same_dir(a: &str, b: &str) -> bool {
        a.trim()
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(b.trim().trim_end_matches('\\'))
    }

    /// Put smk's folder on your user PATH (new terminals find `smk`). Keeps
    /// the value's type, so entries like %USERPROFILE%\bin keep working.
    pub fn path_add(dir: &std::path::Path) -> Result<bool> {
        let added = path_add_in(ENV_KEY, dir)?;
        if added {
            broadcast_env_change();
        }
        Ok(added)
    }

    pub fn path_remove(dir: &std::path::Path) -> Result<()> {
        if path_remove_in(ENV_KEY, dir)? {
            broadcast_env_change();
        }
        Ok(())
    }

    fn path_add_in(key: &str, dir: &std::path::Path) -> Result<bool> {
        let dir = dir.display().to_string();
        let (path, kind) = reg_get_raw(key, "Path").unwrap_or_default();
        if path.split(';').any(|p| same_dir(p, &dir)) {
            return Ok(false);
        }
        let kind = if kind == 0 { REG_SZ } else { kind };
        let new = if path.trim().is_empty() {
            dir
        } else {
            format!("{};{dir}", path.trim_end_matches(';'))
        };
        reg_set_kind(key, "Path", Some(&new), kind)?;
        Ok(true)
    }

    fn path_remove_in(key: &str, dir: &std::path::Path) -> Result<bool> {
        let dir = dir.display().to_string();
        let Some((path, kind)) = reg_get_raw(key, "Path") else {
            return Ok(false);
        };
        let kept: Vec<&str> = path.split(';').filter(|p| !same_dir(p, &dir)).collect();
        if kept.len() == path.split(';').count() {
            return Ok(false);
        }
        reg_set_kind(key, "Path", Some(&kept.join(";")), kind)?;
        Ok(true)
    }

    fn reg_set_kind(sub: &str, name: &str, value: Option<&str>, kind: u32) -> Result<()> {
        let sub_w = wide(sub);
        let mut key: HKEY = std::ptr::null_mut();
        unsafe {
            let rc = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_READ,
                &mut key,
            );
            if rc != 0 {
                return Err(format!("cannot open HKCU\\{sub} (error {rc})"));
            }
            let name_w = wide(name);
            let rc = match value {
                Some(v) => {
                    let data = wide(v);
                    RegSetValueExW(
                        key,
                        name_w.as_ptr(),
                        0,
                        kind,
                        data.as_ptr() as *const u8,
                        (data.len() * 2) as u32,
                    )
                }
                None => match RegDeleteValueW(key, name_w.as_ptr()) {
                    2 => 0, // already absent
                    rc => rc,
                },
            };
            RegCloseKey(key);
            if rc != 0 {
                return Err(format!("cannot set {name} (error {rc})"));
            }
        }
        Ok(())
    }

    fn broadcast_env_change() {
        let what = wide("Environment");
        let mut result = 0usize;
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                what.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2000,
                &mut result,
            );
        }
    }

    /// Set (Some) or remove (None) user-level environment variables, which every
    /// program started afterwards inherits. Returns the previous values.
    pub fn set_global_env(
        vars: &[(String, Option<String>)],
    ) -> Result<Vec<(String, Option<String>)>> {
        let mut previous = Vec::new();
        let mut changed = false;
        for (name, value) in vars {
            let old = reg_get(ENV_KEY, name);
            if old != *value {
                reg_set(ENV_KEY, name, value.as_deref())?;
                changed = true;
            }
            previous.push((name.clone(), old));
        }
        // Waits for every open window to answer: only when there is news.
        if changed {
            broadcast_env_change();
        }
        Ok(previous)
    }

    const TASK: &str = "Smokescreen";

    /// How the task and the login entry start the safe: a short-lived launcher
    /// under a hidden console (no window), which starts the safe with no
    /// console at all and exits. A console host attached to the safe itself
    /// would show a window and hold a handle to it for its whole life.
    fn launch_command(exe: &std::path::Path) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(
            "\"{root}\\System32\\conhost.exe\" --headless \"{}\" __launch",
            exe.display()
        )
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    /// The startup task, started by Task Scheduler as soon as you log in.
    /// Every program pointed at the safe (HTTPS_PROXY) can reach no site at
    /// all until the safe runs, and Windows holds back the login (Run) entries
    /// for a minute or more after login. `schtasks /sc onlogon` needs
    /// administrator rights; the same task given as XML does not.
    fn task_xml(exe: &std::path::Path) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(d), Ok(u)) if !d.is_empty() => format!("{d}\\{u}"),
            (_, Ok(u)) => u,
            _ => String::new(),
        };
        let user = xml_escape(&user);
        format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts the Smokescreen safe when you log in.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{}\System32\conhost.exe</Command><Arguments>--headless "{}" __launch</Arguments></Exec></Actions>
</Task>
"#,
            xml_escape(&root),
            xml_escape(&exe.display().to_string())
        )
    }

    pub fn autostart_install(exe: &std::path::Path) -> Result<()> {
        // Task Scheduler (not any program of yours) starts the launcher, so no
        // agent's process is ever the safe's parent. `smk start` runs it too.
        let file = crate::vault::home().join("startup-task.xml");
        let mut bytes = vec![0xFF, 0xFE]; // UTF-16LE with its byte-order mark
        for u in task_xml(exe).encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let at_logon = std::fs::write(&file, &bytes).is_ok()
            && quiet("schtasks")
                .args(["/create", "/tn", TASK, "/xml"])
                .arg(&file)
                .arg("/f")
                .output()
                .is_ok_and(|o| o.status.success());
        if !at_logon {
            // An on-demand task, as before: the login entry below still
            // starts the safe, only later.
            let action = launch_command(exe);
            let out = quiet("schtasks")
                .args([
                    "/create",
                    "/tn",
                    TASK,
                    "/sc",
                    "ONCE",
                    "/sd",
                    "01/01/2000",
                    "/st",
                    "00:00",
                    "/tr",
                    &action,
                    "/f",
                ])
                .output()
                .map_err(|e| format!("cannot run schtasks: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "could not create the startup task: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        // Kept as a second way in: the launcher does nothing if the safe is
        // already running.
        reg_set(RUN_KEY, TASK, Some(&launch_command(exe)))
    }

    pub fn autostart_remove() -> Result<()> {
        let _ = quiet("schtasks")
            .args(["/delete", "/tn", TASK, "/f"])
            .output();
        reg_set(RUN_KEY, TASK, None)
    }

    /// Start the safe. Prefers the scheduled task; otherwise a detached process
    /// started through a short-lived middle process that exits at once.
    pub fn spawn_detached(exe: &std::path::Path, use_task: bool) -> Result<()> {
        use std::os::windows::process::CommandExt;
        if use_task {
            let out = quiet("schtasks").args(["/run", "/tn", TASK]).output();
            if out.is_ok_and(|o| o.status.success()) {
                return Ok(());
            }
        }
        // Windows hands every inheritable handle to a child. Our stdin/stdout/
        // stderr may be pipes from whoever ran smk (an agent's tool, a script);
        // if the safe kept them, that caller would wait on it forever.
        unsafe {
            use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
            use windows_sys::Win32::System::Console::{
                GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            };
            for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                let h = GetStdHandle(which);
                if !h.is_null() && h as isize != -1 {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                }
            }
        }
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        let spawn = |flags: u32| {
            std::process::Command::new(exe)
                .arg("__safe")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(flags)
                .spawn()
        };
        let child = spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
            .or_else(|_| spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP))
            .map_err(|e| format!("cannot start the safe: {e}"))?;
        drop(child); // closes our handle to it straight away
        Ok(())
    }

    /// Give up SeDebugPrivilege for good. With it, an administrator can open
    /// any process however it is locked; smk never needs it, and without it
    /// the lock check below sees the safe the way any other program does.
    fn drop_debug_privilege() {
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
            SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::OpenProcessToken;
        unsafe {
            let mut token = std::ptr::null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
            {
                return;
            }
            let name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
            let mut tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: std::mem::zeroed(),
                    Attributes: SE_PRIVILEGE_REMOVED,
                }],
            };
            // Not having the privilege at all (ordinary users) is fine.
            if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut tp.Privileges[0].Luid)
                != 0
            {
                AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
            }
            CloseHandle(token);
        }
    }

    /// The program listening on smk's port must be this same smk binary, and it
    /// must be locked. Anything else could be an impostor waiting for a key.
    pub fn listener_is_genuine(port: u16) -> Result<()> {
        drop_debug_privilege();
        let pid = listener_pid(port).ok_or("the safe is not running. Start it: smk start")?;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return Err(format!("cannot inspect the program on port {port}"));
            }
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            let ok =
                QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
            CloseHandle(h);
            if !ok {
                return Err(format!("cannot inspect the program on port {port}"));
            }
            let theirs = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            let ours = std::env::current_exe().map_err(|e| e.to_string())?;
            let same = match (std::fs::canonicalize(&theirs), std::fs::canonicalize(&ours)) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            };
            if !same {
                return Err(format!(
                    "the program on port {port} is {}, not this smk ({}). Not sending it anything.",
                    theirs.display(),
                    ours.display()
                ));
            }
            let readable = OpenProcess(PROCESS_VM_READ, 0, pid);
            if !readable.is_null() {
                CloseHandle(readable);
                let admin = if is_elevated() {
                    " (smk is running as administrator)"
                } else {
                    ""
                };
                return Err(format!(
                    "the program on port {port} is not locked{admin}. Not sending it anything."
                ));
            }
        }
        Ok(())
    }

    fn listener_pid(port: u16) -> Option<u32> {
        unsafe {
            let mut size = 0u32;
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                2,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            let mut buf = vec![0u8; size as usize + 1024];
            if GetExtendedTcpTable(
                buf.as_mut_ptr() as _,
                &mut size,
                0,
                2,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            ) != 0
            {
                return None;
            }
            let count = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
            let rows = buf.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID;
            (0..count).map(|i| *rows.add(i)).find_map(|row| {
                let p = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                let loopback = row.dwLocalAddr == u32::from_ne_bytes([127, 0, 0, 1]);
                (p == port && loopback).then_some(row.dwOwningPid)
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The startup task as smk writes it registers without administrator
        /// rights, and as a logon task. Registers a scratch task, then removes
        /// it. `cargo test task_xml -- --ignored` (changes Task Scheduler).
        #[test]
        #[ignore]
        fn task_xml_registers_as_a_logon_task() {
            let dir = std::env::temp_dir().join("smk-task-test");
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("task.xml");
            let mut bytes = vec![0xFF, 0xFE];
            for u in
                task_xml(std::path::Path::new(r"C:\Program Files\x & y\smk.exe")).encode_utf16()
            {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            std::fs::write(&file, &bytes).unwrap();
            let name = "SmokescreenTaskTest";
            let out = std::process::Command::new("schtasks")
                .args(["/create", "/tn", name, "/xml"])
                .arg(&file)
                .arg("/f")
                .output()
                .unwrap();
            let query = std::process::Command::new("schtasks")
                .args(["/query", "/tn", name, "/fo", "list", "/v"])
                .output()
                .unwrap();
            let _ = std::process::Command::new("schtasks")
                .args(["/delete", "/tn", name, "/f"])
                .output();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let q = String::from_utf8_lossy(&query.stdout);
            assert!(q.contains("At logon time"), "{q}");
            assert!(q.contains(r"x & y\smk.exe"), "{q}");
        }

        #[test]
        fn path_keeps_expandable_entries() {
            // A scratch key, never the real Environment key.
            let key = r"Software\SmokescreenTest";
            let reg = |args: &[&str]| {
                std::process::Command::new("reg")
                    .args(args)
                    .output()
                    .unwrap()
            };
            reg(&["delete", &format!(r"HKCU\{key}"), "/f"]);
            reg(&[
                "add",
                &format!(r"HKCU\{key}"),
                "/v",
                "Path",
                "/t",
                "REG_EXPAND_SZ",
                "/d",
                r"%USERPROFILE%\bin;C:\tools",
                "/f",
            ]);
            let dir = std::path::Path::new(r"C:\Smk Test\bin");
            assert!(path_add_in(key, dir).unwrap());
            assert!(!path_add_in(key, dir).unwrap(), "added twice");
            let (v, kind) = reg_get_raw(key, "Path").unwrap();
            assert_eq!(kind, 2, "must stay REG_EXPAND_SZ");
            assert_eq!(v, r"%USERPROFILE%\bin;C:\tools;C:\Smk Test\bin");
            assert!(path_remove_in(key, dir).unwrap());
            let (v, kind) = reg_get_raw(key, "Path").unwrap();
            assert_eq!((v.as_str(), kind), (r"%USERPROFILE%\bin;C:\tools", 2));
            reg(&["delete", &format!(r"HKCU\{key}"), "/f"]);
        }
    }
}

#[cfg(unix)]
mod imp {
    use super::*;

    /// One line typed in this terminal, not shown on screen. None: Ctrl+C,
    /// or stdin is not a terminal.
    pub fn read_hidden() -> Option<zeroize::Zeroizing<String>> {
        static OLD: std::sync::OnceLock<libc::termios> = std::sync::OnceLock::new();
        // Ctrl+C ends smk as usual, but not with the terminal left silent.
        extern "C" fn restore(_: libc::c_int) {
            if let Some(old) = OLD.get() {
                unsafe { libc::tcsetattr(0, libc::TCSANOW, old) };
            }
            unsafe { libc::_exit(130) };
        }
        unsafe {
            let mut old: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut old) != 0 {
                return None;
            }
            let _ = OLD.set(old);
            let before = libc::signal(
                libc::SIGINT,
                restore as extern "C" fn(libc::c_int) as libc::sighandler_t,
            );
            let mut quiet = old;
            quiet.c_lflag &= !libc::ECHO;
            quiet.c_lflag |= libc::ICANON;
            libc::tcsetattr(0, libc::TCSANOW, &quiet);
            let mut line = String::new();
            let read = std::io::stdin().read_line(&mut line);
            libc::tcsetattr(0, libc::TCSANOW, &old);
            libc::signal(libc::SIGINT, before);
            eprintln!();
            read.ok()?;
            typed_line(line)
        }
    }

    pub fn lock_process(_new_objects: bool) -> Result<()> {
        unsafe {
            // No core dumps of a process that holds keys.
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &zero);
            #[cfg(target_os = "linux")]
            {
                // Not dumpable: other processes of this user cannot ptrace it or
                // read /proc/<pid>/mem.
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    return Err("could not lock the process".into());
                }
            }
            #[cfg(target_os = "macos")]
            {
                // Refuse debuggers. Release builds are also signed with the
                // hardened runtime, which blocks task_for_pid from other programs.
                const PT_DENY_ATTACH: libc::c_int = 31;
                libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn exclude_from_capture(_ns_view: isize) {
        unsafe {
            use std::ffi::{c_char, c_void};
            #[link(name = "objc")]
            unsafe extern "C" {
                fn sel_registerName(name: *const c_char) -> *mut c_void;
                fn objc_msgSend();
            }
            let view = _ns_view as *mut c_void;
            if view.is_null() {
                return;
            }
            let get: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const ());
            let set: extern "C" fn(*mut c_void, *mut c_void, usize) =
                std::mem::transmute(objc_msgSend as *const ());
            let window = get(view, sel_registerName(c"window".as_ptr()));
            if !window.is_null() {
                set(window, sel_registerName(c"setSharingType:".as_ptr()), 0); // NSWindowSharingNone
            }
        }
    }

    pub fn input_from_person() -> bool {
        true
    }

    /// End this process now, without an abort's core dump or crash report.
    pub fn die() -> ! {
        unsafe { libc::_exit(3) }
    }

    /// Core dumps are already off (lock_process).
    pub fn no_crash_reports() {}

    pub fn untrust_hash(_hash: &str) -> bool {
        #[cfg(target_os = "macos")]
        return std::process::Command::new("security")
            .args(["delete-certificate", "-Z", &_hash.to_ascii_uppercase()])
            .output()
            .is_ok_and(|o| o.status.success());
        #[cfg(not(target_os = "macos"))]
        false
    }

    /// The SHA-1 of every Smokescreen authority in your login keychain.
    pub fn trusted_smk_certs() -> Vec<String> {
        #[cfg(target_os = "macos")]
        if let Ok(out) = std::process::Command::new("security")
            .args(["find-certificate", "-a", "-Z", "-c", "Smokescreen local CA"])
            .output()
        {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.trim().strip_prefix("SHA-1 hash:"))
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| h.len() == 40)
                .collect();
        }
        Vec::new()
    }

    pub fn is_physical_device(_id: &winit::event::DeviceId) -> bool {
        true
    }

    pub fn cursor_in_window(_hwnd: isize) -> Option<(f64, f64)> {
        None
    }

    fn env_file() -> PathBuf {
        home().join("env.sh")
    }

    /// Writes ~/.smokescreen/env.sh and makes shells load it.
    pub fn set_global_env(
        vars: &[(String, Option<String>)],
    ) -> Result<Vec<(String, Option<String>)>> {
        let path = env_file();
        let mut current: Vec<(String, String)> = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.strip_prefix("export "))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.trim_matches('\'').to_string()))
            .collect();
        let mut previous = Vec::new();
        for (name, value) in vars {
            previous.push((name.clone(), std::env::var(name).ok()));
            current.retain(|(k, _)| k != name);
            if let Some(v) = value {
                current.push((name.clone(), v.clone()));
            }
            #[cfg(target_os = "macos")]
            {
                let mut cmd = std::process::Command::new("launchctl");
                match value {
                    Some(v) => cmd.args(["setenv", name, v]),
                    None => cmd.args(["unsetenv", name]),
                };
                let _ = cmd.output();
            }
        }
        let mut body: String = current
            .iter()
            .map(|(k, v)| format!("export {k}='{}'\n", v.replace('\'', "")))
            .collect();
        // smk's own folder on PATH, once, so new shells find `smk`.
        if let Some(dir) = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.display().to_string()))
        {
            let dir = dir.replace('\'', "");
            body.push_str(&format!(
                "case \":$PATH:\" in *\":{dir}:\"*) ;; *) PATH='{dir}':\"$PATH\"; export PATH ;; esac\n"
            ));
        }
        crate::vault::write_atomic(
            &path,
            format!("# Written by smk. Values here are placeholders, never keys.\n{body}")
                .as_bytes(),
        )?;
        let hook = format!(
            "[ -f \"{0}\" ] && . \"{0}\" # smokescreen\n",
            path.display()
        );
        if let Some(h) = std::env::var_os("HOME") {
            let h = PathBuf::from(h);
            for rc in [".zshrc", ".bashrc", ".profile"] {
                let file = h.join(rc);
                let text = std::fs::read_to_string(&file).unwrap_or_default();
                if !text.contains("# smokescreen")
                    && (file.exists()
                        || rc == ".zshrc" && cfg!(target_os = "macos")
                        || rc == ".profile")
                {
                    let _ = std::fs::write(
                        &file,
                        format!(
                            "{text}{}{hook}",
                            if text.is_empty() || text.ends_with('\n') {
                                ""
                            } else {
                                "\n"
                            }
                        ),
                    );
                }
            }
        }
        Ok(previous)
    }

    pub fn autostart_install(exe: &std::path::Path) -> Result<()> {
        let h = PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?);
        #[cfg(target_os = "macos")]
        {
            let dir = h.join("Library/LaunchAgents");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>com.smokescreen.safe</string><key>ProgramArguments</key><array><string>{}</string><string>__safe</string></array><key>RunAtLoad</key><true/></dict></plist>\n",
                exe.display()
            );
            std::fs::write(dir.join("com.smokescreen.safe.plist"), plist)
                .map_err(|e| e.to_string())?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let dir = h.join(".config/systemd/user");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let unit = format!(
                "[Unit]\nDescription=Smokescreen safe\n\n[Service]\nExecStart={} __safe\n\n[Install]\nWantedBy=default.target\n",
                exe.display()
            );
            std::fs::write(dir.join("smokescreen.service"), unit).map_err(|e| e.to_string())?;
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "enable", "smokescreen.service"])
                .output();
        }
        Ok(())
    }

    pub fn autostart_remove() -> Result<()> {
        if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
            let _ = std::fs::remove_file(h.join("Library/LaunchAgents/com.smokescreen.safe.plist"));
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "disable", "smokescreen.service"])
                .output();
            let _ = std::fs::remove_file(h.join(".config/systemd/user/smokescreen.service"));
        }
        Ok(())
    }

    pub fn spawn_detached(exe: &std::path::Path, _use_task: bool) -> Result<()> {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("__safe")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        cmd.spawn()
            .map_err(|e| format!("cannot start the safe: {e}"))?;
        Ok(())
    }

    pub fn listener_is_genuine(_port: u16) -> Result<()> {
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod store_tests {
    use super::imp::roots;

    /// Add, find, recognise and remove a Smokescreen-style authority in a
    /// private test store (Windows asks nothing for those), with the same
    /// calls the safe uses on your trusted roots.
    #[test]
    fn crypt32_add_list_remove() {
        let s = roots::open_named("SmokescreenTest").expect("open test store");
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(
            rcgen::DnType::CommonName,
            "Smokescreen local CA test.example",
        );
        p.distinguished_name
            .push(rcgen::DnType::OrganizationName, "Smokescreen");
        let der = p.self_signed(&key).unwrap().der().to_vec();
        let hash = super::sha1_hex(&der);
        roots::add(&s, &der).expect("add");
        let found = roots::list(&s);
        assert!(found.contains(&(hash.clone(), true)), "{found:?}");
        assert!(roots::remove(&s, &hash));
        assert!(!roots::list(&s).iter().any(|(h, _)| *h == hash));
        drop(s);
        let _ = std::process::Command::new("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\SystemCertificates\SmokescreenTest",
                "/f",
            ])
            .output();
    }

    /// Reads your real trusted roots (read only).
    #[test]
    #[ignore]
    fn lists_smokescreen_roots() {
        for h in super::trusted_smk_certs() {
            println!("smk root: {h}");
        }
    }
}
