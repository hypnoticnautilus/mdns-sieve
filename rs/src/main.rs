mod mdns;
mod ssdp;
mod config;
mod database;
mod server;
mod reflector;

use std::sync::Arc;
use tokio::sync::Mutex;
use clap::Parser;
use crate::config::AppConfig;
use crate::server::{CommandServerManager, run_command_server};
use crate::reflector::Reflector;
use tokio::signal;

#[derive(Parser, Debug)]
#[command(author, version = env!("MDNS_SIEVE_FULL_VERSION"), about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "/etc/mdns-sieve.yaml")]
    config: String,
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    
    let (config, config_data) = match AppConfig::load_from_file_with_data(&args.config) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };
    let config_writable = crate::config::is_config_writable(&args.config);
    if !config_writable {
        eprintln!(
            "Warning: Configuration file '{}' is not writable; Web UI changes will not persist across restarts.",
            args.config
        );
    }

    let config_arc = Arc::new(config);
    let (config_tx, config_rx) = tokio::sync::watch::channel(config_arc.clone());

    let mut mgr_inner = CommandServerManager::new(
        config_arc.web_server.clone(),
        config_arc.tracking.clone(),
        config_arc.interfaces.clone(),
    );
    mgr_inner.set_config_context(args.config.clone(), config_data, config_tx);
    let manager = Arc::new(Mutex::new(mgr_inner));

    if let Some(ws_cfg) = &config_arc.web_server {
        if !ws_cfg.disabled {
            let mgr_clone = manager.clone();
            let host = ws_cfg.host.clone();
            let port = ws_cfg.port;
            tokio::spawn(async move {
                run_command_server(mgr_clone, host, port).await;
            });
        }
    }

    let reflector = Reflector::new(config_rx.clone(), manager.clone());
    
    let _reflector_handle = tokio::spawn(async move {
        reflector.run().await;
    });

    let mut ssdp_reflector = crate::ssdp::SsdpReflector::new(config_rx, manager.clone(), args.verbose);
    let _ssdp_handle = tokio::spawn(async move {
        ssdp_reflector.run().await;
    });

    let flush_mgr = manager.clone();
    let _flush_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        // Skip the immediate first tick so startup does not trigger an instant flush
        interval.tick().await;
        loop {
            interval.tick().await;
            let flush_task = {
                let mut mgr = flush_mgr.lock().await;
                mgr.rollover_hour_if_needed(crate::server::now_unix_secs());
                mgr.prepare_flush_task(false, true)
            };
            if let Some(task) = flush_task {
                let _ = tokio::task::spawn_blocking(move || task.execute()).await;
            }
        }
    });

    // Handle signals for graceful shutdown
    match signal::ctrl_c().await {
        Ok(()) => {
            println!("Received Ctrl-C, shutting down gracefully...");
        },
        Err(err) => {
            eprintln!("Unable to listen for shutdown signal: {}", err);
        },
    }

    let mut mgr = manager.lock().await;
    mgr.flush_stats(true);
    
    Ok(())
}
