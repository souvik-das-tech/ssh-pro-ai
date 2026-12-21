//! Entry point: `sshpro` (Windows: desktop window; Linux: starts the backend and opens the UI in
//! the browser), `sshpro --serve` (backend only, prints the URL; used for servers and Docker, see
//! `--host`, `--port`, `--token`), or `sshpro --mcp` (stdio MCP server for AI clients).
//!
//! The Windows window is a native WebView2 view (wry + tao) showing the web UI in web/, served by
//! the Rust backend on 127.0.0.1 with a per-launch token.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agy;
mod backup;
mod brain;
mod crypto;
mod db;
mod importer;
mod localexec;
mod mcp;
mod paths;
mod providers;
mod router;
mod safety;
mod server;
mod shlex;
mod sshpool;
mod util;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crate::db::Database;
use crate::paths::{db_path, logs_dir};
use crate::server::Backend;

const TITLE: &str = "SSH Pro AI";

/// Messages to the window's event loop.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug)]
enum UserEvent {
    /// another start of the app: come to the front
    Show,
    /// the UI switched theme (true = dark)
    Theme(bool),
}

fn setup_logging(stderr_logs: bool) -> tracing_appender::non_blocking::WorkerGuard {
    use tracing_subscriber::prelude::*;
    let file = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("sshpro-rust")
        .filename_suffix("log")
        .max_log_files(5)
        .build(logs_dir())
        .expect("log folder");
    let (writer, guard) = tracing_appender::non_blocking(file);
    let filter = tracing_subscriber::EnvFilter::try_from_env("SSHPRO_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,russh=warn,russh_sftp=warn,hyper=warn"));
    let file_layer = tracing_subscriber::fmt::layer().with_writer(writer).with_ansi(false);
    let stderr_layer = stderr_logs.then(|| tracing_subscriber::fmt::layer().with_writer(std::io::stderr));
    tracing_subscriber::registry().with(filter).with(file_layer).with(stderr_layer).init();
    guard
}

struct Args {
    serve: bool,
    mcp: bool,
    host: String,
    port: u16,
    token: Option<String>,
}

const USAGE: &str = "usage: sshpro [--serve] [--host ADDR] [--port N] [--token SECRET] [--mcp]
  --serve   backend only (no window); print the URL to open in a browser
  --host    address to listen on (default 127.0.0.1; 0.0.0.0 = reachable from the network,
            then an access token is required). Env: SSHPRO_HOST
  --port    port to listen on (default: any free port). Env: SSHPRO_PORT
  --token   fixed access token, at least 12 characters (default: random per start). Env: SSHPRO_TOKEN
  --mcp     run as a stdio MCP server for AI clients";

fn parse_args() -> Result<Args, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let mut args = Args {
        serve: false,
        mcp: false,
        host: env("SSHPRO_HOST").unwrap_or_else(|| "127.0.0.1".into()),
        port: match env("SSHPRO_PORT") {
            Some(p) => p.trim().parse().map_err(|_| "SSHPRO_PORT must be a number".to_string())?,
            None => 0,
        },
        token: env("SSHPRO_TOKEN"),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--serve" => args.serve = true,
            "--mcp" => args.mcp = true,
            "--host" => args.host = it.next().ok_or("--host needs an address")?,
            "--port" => args.port = it.next().and_then(|p| p.parse().ok()).ok_or("--port needs a number")?,
            "--token" => args.token = Some(it.next().ok_or("--token needs a value")?),
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument: {other}\n{USAGE}")),
        }
    }
    if let Some(t) = &args.token {
        if t.len() < 12 {
            return Err("the access token must be at least 12 characters".into());
        }
    }
    Ok(args)
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("sshpro-backend").build().expect("tokio runtime")
}

/// Open the database and start the backend; returns it with the UI's URL.
async fn start_backend(host: &str, port: u16, token: Option<String>) -> anyhow::Result<(Arc<Backend>, String)> {
    let db = Arc::new(Database::open(&db_path())?);
    let backend = Backend::new(db, token);
    let url = server::serve(backend.clone(), host, port).await?;
    Ok((backend, url))
}

/// Wait for Ctrl+C or (Docker stop, systemd) SIGTERM.
async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Backend without a native window: servers, Docker, and the Linux desktop (with `open_browser`).
fn run_server(args: Args, open_browser: bool) -> ExitCode {
    win::attach_console();
    let open_to_network = !is_loopback(&args.host);
    if open_to_network && args.token.is_none() {
        eprintln!("No SSHPRO_TOKEN set: using a random access token for this run (set SSHPRO_TOKEN to keep one).");
    }
    let rt = runtime();
    rt.block_on(async {
        let (backend, url) = match start_backend(&args.host, args.port, args.token.clone()).await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("Backend failed to start: {e}");
                return ExitCode::FAILURE;
            }
        };
        if open_to_network {
            // the token is what protects every server in the list: show it only where the operator looks
            let port = url.split("://").nth(1).and_then(|r| r.split('/').next()).and_then(|h| h.rsplit(':').next()).unwrap_or("");
            let token = url.rsplit("?t=").next().unwrap_or("");
            println!("SSH Pro AI {} listening on {}:{port}", env!("CARGO_PKG_VERSION"), args.host);
            let hint = if args.token.is_some() { ".".to_string() } else { format!(": {token}") };
            println!("Open http://<this-host>:{port}/ and sign in with the access token{hint}");
        } else {
            println!("{url}");
        }
        if open_browser {
            open_ui(&url);
        }
        wait_for_stop().await;
        let _ = tokio::time::timeout(Duration::from_secs(10), backend.shutdown()).await;
        ExitCode::SUCCESS
    })
}

/// Linux desktop: an app-style window of Chrome / Chromium / Edge when there is one, else the
/// default browser.
#[cfg(not(windows))]
fn open_ui(url: &str) {
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return; // headless
    }
    for name in ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"] {
        if let Some(path) = paths::which(name) {
            let started = std::process::Command::new(path)
                .arg(format!("--app={url}"))
                .arg("--class=sshpro")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            if started.is_ok() {
                return;
            }
        }
    }
    server::open_in_browser(url);
}

#[cfg(windows)]
fn open_ui(url: &str) {
    server::open_in_browser(url);
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            win::attach_console();
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let _log = setup_logging(!args.mcp);
    if args.mcp {
        let rt = runtime();
        return rt.block_on(async {
            let db = match Database::open(&db_path()) {
                Ok(d) => Arc::new(d),
                Err(e) => {
                    tracing::error!("MCP failed to open database: {e:#}");
                    return ExitCode::FAILURE;
                }
            };
            let ssh = Arc::new(crate::sshpool::SshManager::new(db.clone()));
            mcp::serve_stdio(db, ssh.clone()).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), ssh.close()).await;
            ExitCode::SUCCESS
        });
    }
    if args.serve {
        return run_server(args, false);
    }
    run_window(args)
}

#[cfg(windows)]
fn run_window(args: Args) -> ExitCode {
    let port = args.port;
    use tao::dpi::LogicalSize;
    use tao::event::{Event, StartCause, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::windows::{IconExtWindows, WindowExtWindows};
    use tao::window::{Icon, Theme, WindowBuilder};
    use wry::{NewWindowResponse, PermissionKind, PermissionResponse, WebContext, WebViewBuilder};

    win::set_app_id();
    // One window at a time: a second double-click brings the first to the front.
    let Some(show_signal) = win::single_instance() else {
        return ExitCode::SUCCESS;
    };

    let rt = runtime();
    let (backend, url) = match rt.block_on(start_backend("127.0.0.1", port, None)) {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("Backend failed to start: {e:#}");
            rfd::MessageDialog::new()
                .set_title(TITLE)
                .set_level(rfd::MessageLevel::Error)
                .set_description(format!("Backend failed to start:\n{e:#}"))
                .show();
            return ExitCode::FAILURE;
        }
    };
    tracing::info!("SSH Pro AI {} (Rust) on {}", env!("CARGO_PKG_VERSION"), url.split('?').next().unwrap_or(""));

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    win::watch_show_signal(show_signal, move || {
        let _ = proxy.send_event(UserEvent::Show);
    });
    let proxy = event_loop.create_proxy();
    backend.set_theme_listener(move |theme| {
        let _ = proxy.send_event(UserEvent::Theme(theme == "dark"));
    });
    let mut dark = server::ui_theme() == "dark";

    // 1480 x 920, but never bigger than the screen without the taskbar (at 125 % scaling a
    // 1080p screen is only 1536 x ~830), and centred on it
    let scale = event_loop.primary_monitor().map(|m| m.scale_factor()).unwrap_or(1.0);
    let (wx, wy, ww, wh) = win::work_area().unwrap_or((0, 0, (1480.0 * scale) as i32, (920.0 * scale) as i32));
    let frame = 40.0 * scale; // title bar + borders, outside the inner size
    let width = (1480.0 * scale).min(ww as f64 * 0.94);
    let height = (920.0 * scale).min(wh as f64 * 0.94 - frame);
    let window = WindowBuilder::new()
        .with_title(TITLE)
        .with_inner_size(tao::dpi::PhysicalSize::new(width, height))
        .with_position(tao::dpi::PhysicalPosition::new(wx as f64 + (ww as f64 - width) / 2.0,
                                                       wy as f64 + (wh as f64 - height - frame) / 2.0))
        .with_min_inner_size(LogicalSize::new(980.0, 620.0))
        .with_theme(Some(if dark { Theme::Dark } else { Theme::Light }))
        .with_window_icon(Icon::from_resource(1, None).ok())
        .build(&event_loop)
        .expect("window");
    win::title_bar(window.hwnd(), dark);

    let origin = url.split("/?").next().unwrap_or("").to_string();
    let mut context = WebContext::new(Some(paths::data_dir().join("webview2")));
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_url(&url)
        .with_background_color(if dark { (11, 15, 23, 255) } else { (244, 246, 251, 255) })
        .with_clipboard(true)
        .with_devtools(cfg!(debug_assertions))
        .with_permission_handler(|kind| match kind {
            // xterm.js paste and "copy answer" use the clipboard (Qt: JavascriptCanPaste)
            PermissionKind::ClipboardRead => PermissionResponse::Allow,
            _ => PermissionResponse::Default,
        })
        .with_download_started_handler(|_url, path| {
            // Downloads (the backup export) only go where the user says: ask where to save.
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "backup.sshpro".into());
            let chosen = rfd::FileDialog::new()
                .set_title("Save backup")
                .set_directory(paths::home_dir().join("Documents"))
                .set_file_name(name)
                .add_filter("SSH Pro AI backup", &["sshpro"])
                .add_filter("All files", &["*"])
                .save_file();
            match chosen {
                Some(p) => {
                    *path = p;
                    true
                }
                None => false,
            }
        })
        .with_new_window_req_handler(|url, _| {
            server::open_in_browser(&url);
            NewWindowResponse::Deny
        })
        .with_navigation_handler(move |nav| {
            if nav.starts_with(&origin) || nav.starts_with("about:") || nav.starts_with("blob:") || nav.starts_with("data:") {
                return true;
            }
            server::open_in_browser(&nav); // links leave the app for the default browser
            false
        })
        .build(&window);
    let webview = match webview {
        Ok(w) => w,
        Err(e) => {
            tracing::error!("WebView2 failed: {e}");
            rfd::MessageDialog::new()
                .set_title(TITLE)
                .set_level(rfd::MessageLevel::Error)
                .set_description(format!(
                    "The Microsoft Edge WebView2 Runtime is needed to show the window:\n{e}\n\n\
                     Install it from https://developer.microsoft.com/microsoft-edge/webview2/"
                ))
                .show();
            return ExitCode::FAILURE;
        }
    };

    let mut rt = Some(rt);
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _keep = (&webview, &context);
        match event {
            // tao re-applies its own frame theme while the window opens: set the caption after it
            Event::NewEvents(StartCause::Init) | Event::WindowEvent { event: WindowEvent::ThemeChanged(_), .. } => {
                win::title_bar(window.hwnd(), dark);
            }
            Event::UserEvent(UserEvent::Theme(is_dark)) => {
                dark = is_dark;
                window.set_theme(Some(if dark { Theme::Dark } else { Theme::Light }));
                win::title_bar(window.hwnd(), dark);
            }
            Event::UserEvent(UserEvent::Show) => {
                tracing::info!("Another start: bringing the window to the front");
                window.set_minimized(false);
                window.set_visible(true);
                window.set_focus();
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                window.set_visible(false);
                // close the AI sessions (their processes) and the SSH connections, then leave: a pipe
                // read of a finished child can still hold a runtime thread, so do not wait for it
                if let Some(rt) = rt.take() {
                    rt.block_on(async {
                        let _ = tokio::time::timeout(Duration::from_secs(10), backend.shutdown()).await;
                    });
                    rt.shutdown_timeout(Duration::from_secs(2));
                }
                tracing::info!("Window closed");
                *control_flow = ControlFlow::Exit;
                std::process::exit(0);
            }
            _ => {}
        }
    })
}

/// Linux has no native window: start the backend and show the UI in the browser.
#[cfg(not(windows))]
fn run_window(args: Args) -> ExitCode {
    run_server(args, true)
}

/// Small Win32 helpers: console for --serve, taskbar identity, single instance, dark title bar.
#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn attach_console() {
        unsafe { windows_sys::Win32::System::Console::AttachConsole(windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS) };
    }

    /// Own taskbar group and icon.
    pub fn set_app_id() {
        let id = wide("SSHProAI.Desktop");
        unsafe { windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(id.as_ptr()) };
    }

    pub struct ShowSignal(HANDLE);
    unsafe impl Send for ShowSignal {}

    /// None if another instance runs (it was asked to come to the front).
    pub fn single_instance() -> Option<ShowSignal> {
        let user = std::env::var("USERNAME").unwrap_or_default();
        // one window per data folder: a copy run on its own SSHPRO_DATA_DIR (tests) is separate
        let folder = crate::paths::data_dir().to_string_lossy().to_lowercase();
        let tag = folder.bytes().fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(b as u64));
        let name = wide(&format!("Local\\SSHProAI-Rust-{user}-{tag:x}"));
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
        if event.is_null() {
            return Some(ShowSignal(event)); // cannot tell: just run
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // this process got the user's click: let the running one take the foreground
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(
                    windows_sys::Win32::UI::WindowsAndMessaging::ASFW_ANY,
                );
                SetEvent(event)
            };
            return None;
        }
        Some(ShowSignal(event))
    }

    pub fn watch_show_signal(signal: ShowSignal, on_show: impl Fn() + Send + 'static) {
        if signal.0.is_null() {
            return;
        }
        std::thread::spawn(move || {
            let signal = signal;
            loop {
                if unsafe { WaitForSingleObject(signal.0, INFINITE) } != 0 {
                    return;
                }
                on_show();
            }
        });
    }

    /// The primary screen without the taskbar: (x, y, width, height) in physical pixels.
    pub fn work_area() -> Option<(i32, i32, i32, i32)> {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA};
        let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut r as *mut RECT as _, 0) };
        (ok != 0 && r.right > r.left).then(|| (r.left, r.top, r.right - r.left, r.bottom - r.top))
    }

    /// Title bar in the app's colours: #0b0f17 (dark) or #f4f6fb (light).
    pub fn title_bar(hwnd: isize, dark: bool) {
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        // Windows 11: DWMWA_USE_IMMERSIVE_DARK_MODE = 20, DWMWA_CAPTION_COLOR = 35
        let on: i32 = dark as i32;
        let color: u32 = if dark { 0x0017_0F0B } else { 0x00FB_F6F4 }; // COLORREF 0x00BBGGRR
        unsafe {
            DwmSetWindowAttribute(hwnd as _, 20, &on as *const _ as _, 4);
            DwmSetWindowAttribute(hwnd as _, 35, &color as *const _ as _, 4);
        }
    }
}

#[cfg(not(windows))]
mod win {
    pub fn attach_console() {}
}
