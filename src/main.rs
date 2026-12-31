use std::process::ExitCode;
use std::sync::Arc;

use eframe::egui;
use ferrox::app::FerroxApp;
use ferrox::ssh::run_askpass_helper;
use tracing_subscriber::EnvFilter;

fn main() {
    // OpenSSH invokes the executable named by SSH_ASKPASS directly, passing
    // only its prompt as an argument. The inherited private-socket variables
    // identify this process as the askpass helper. `--askpass` is also
    // accepted for manual diagnostics. This mode runs before logging or GUI
    // initialisation and never prints secrets.
    // Checked first: the proxy helper is a child of ssh and inherits the
    // askpass variables. A server's prompt is one argument, never six.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args.len() == 6 && args[0] == "--proxy" {
        std::process::exit(
            if ferrox::proxy::run_helper(&args[1..]) == ExitCode::SUCCESS {
                0
            } else {
                1
            },
        );
    }

    let askpass_mode = std::env::args_os().skip(1).any(|arg| arg == "--askpass")
        || (std::env::var_os("FERROX_ASKPASS_SOCKET").is_some()
            && std::env::var_os("FERROX_ASKPASS_TOKEN").is_some());
    if askpass_mode {
        std::process::exit(if run_askpass_helper() == ExitCode::SUCCESS {
            0
        } else {
            1
        });
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    // The FTP library traces whole commands, the password among them.
    let filter = filter.add_directive("suppaftp=off".parse().expect("static directive"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    if let Err(err) = run_gui() {
        eprintln!("FerroX: не удалось запустить графический интерфейс: {err:?}");
        std::process::exit(1);
    }
}

fn run_gui() -> eframe::Result<()> {
    let icon = image::load_from_memory(include_bytes!("../assets/icon.png"))
        .ok()
        .map(|image| image.to_rgba8())
        .map(|image| {
            let (width, height) = image.dimensions();
            Arc::new(egui::IconData {
                rgba: image.into_raw(),
                width,
                height,
            })
        });

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1320.0, 840.0])
        .with_min_inner_size([980.0, 620.0])
        .with_app_id("io.ferrox.FerroX")
        .with_title("FerroX — терминал, SSH и SFTP");
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    // winit implements file drag and drop for X11 only, so a Wayland session
    // with XWayland uses that. FERROX_WAYLAND=1 keeps the native backend.
    #[cfg(target_os = "linux")]
    if std::env::var_os("DISPLAY").is_some() && std::env::var_os("FERROX_WAYLAND").is_none() {
        use winit::platform::x11::EventLoopBuilderExtX11;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_x11();
        }));
    }
    eframe::run_native(
        "FerroX",
        options,
        Box::new(|cc| Ok(Box::new(FerroxApp::new(cc)))),
    )
}
