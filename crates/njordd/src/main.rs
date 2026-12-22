use njordd::config::Config;
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::sync::watch;
use tracing::{error, info};

fn usage() -> ExitCode {
    eprintln!("usage: njordd --config FILE [--check]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut config: Option<PathBuf> = None;
    let mut check = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => config = args.next().map(PathBuf::from),
            "--check" => check = true,
            "--version" => {
                println!("njordd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => return usage(),
        }
    }
    let Some(path) = config else { return usage() };
    let cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("njordd: config: {e}");
            return ExitCode::FAILURE;
        }
    };
    if check {
        println!(
            "config ok: node {}, {} link(s)",
            cfg.node.name,
            cfg.links.len()
        );
        return ExitCode::SUCCESS;
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async move {
        let (stop_tx, stop_rx) = watch::channel(false);
        info!(node = %cfg.node.name, version = env!("CARGO_PKG_VERSION"), "njordd starting");
        cfg.warn_if_readable(&path);
        let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
        let daemon = tokio::spawn(njordd::run_reloadable(
            cfg,
            Default::default(),
            stop_rx,
            reload_rx,
        ));
        tokio::spawn(async move {
            wait_for_signal(path, reload_tx).await;
            info!("stop requested");
            let _ = stop_tx.send(true);
        });
        match daemon.await {
            Ok(Ok(())) => {
                info!("njordd stopped");
                ExitCode::SUCCESS
            }
            Ok(Err(e)) => {
                error!("njordd: {e}");
                ExitCode::FAILURE
            }
            Err(e) => {
                error!("njordd: {e}");
                ExitCode::FAILURE
            }
        }
    })
}

/// Wait for SIGINT or SIGTERM. SIGHUP (`systemctl reload`) reads the
/// config file again and hands it to the daemon if it is valid; if not,
/// the running config stays.
async fn wait_for_signal(path: PathBuf, reload: tokio::sync::mpsc::Sender<Config>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return,
                _ = term.recv() => return,
                _ = hup.recv() => match Config::load(&path) {
                    Ok(c) => {
                        info!(config = %path.display(), "SIGHUP: reloading config");
                        c.warn_if_readable(&path);
                        if reload.try_send(c).is_err() {
                            error!("SIGHUP: a reload is still being applied, this one is dropped; send SIGHUP again");
                        }
                    }
                    Err(e) => error!(config = %path.display(),
                        "SIGHUP: config is NOT valid, keeping the running one: {e}"),
                },
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, reload);
        let _ = tokio::signal::ctrl_c().await;
    }
}
