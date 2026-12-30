//! `ncpd` — the NekoChannelProject node daemon.
//!
//! Loads (or creates) an identity, opens the persistent store, binds the UDP
//! transport, and runs the node loop until interrupted. This is the production
//! entry point that ties every layer together.
//!
//! Usage:
//!   ncpd [--listen ADDR] [--mnemonic "word word ..."] [--db PATH]
//!        [--bootstrap ADDR,...] [--channels ID,ID,...]
//!
//! With no `--mnemonic`, a brand-new identity is generated and its recovery
//! phrase printed once (store it somewhere safe — it is the only backup).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use ncp_crypto::addr::encode_npub;
use ncp_crypto::{identity_from_mnemonic, generate_identity};
use ncp_node::{run_node, NodeConfig, NodeCore};
use ncp_store::Store;
use ncp_types::id::ChannelId;

fn parse_channels(list: &str) -> Vec<ChannelId> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| ChannelId::from_hex(s).unwrap_or_else(|_| ChannelId::sha256(s.as_bytes())))
        .collect()
}

fn print_help() {
    println!(
        "ncpd — NekoChannelProject node daemon\n\n\
         Usage: ncpd [OPTIONS]\n\n\
         Options:\n\
         \x20 --listen ADDR        UDP bind address (default 0.0.0.0:5000)\n\
         \x20 --mnemonic WORDS     Restore identity from a BIP-39 phrase\n\
         \x20 --db PATH            SQLite database file (default in-memory)\n\
         \x20 --bootstrap ADDR,... Bootstrap node endpoints\n\
         \x20 --channels ID,...    Channel ids this node serves\n\
         \x20 --help               Show this help"
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ncp=info".into()),
        )
        .init();

    let mut args = std::env::args().skip(1);
    let mut listen: SocketAddr = "0.0.0.0:5000".parse().unwrap();
    let mut mnemonic: Option<String> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut bootstrap: Vec<SocketAddr> = Vec::new();
    let mut served: Vec<ChannelId> = Vec::new();

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            "--listen" => {
                listen = args
                    .next()
                    .ok_or_else(|| anyhow!("--listen needs an address"))?
                    .parse()
                    .context("invalid --listen address")?;
            }
            "--mnemonic" => {
                mnemonic = Some(args.next().ok_or_else(|| anyhow!("--mnemonic needs words"))?);
            }
            "--db" => {
                db_path = Some(PathBuf::from(
                    args.next().ok_or_else(|| anyhow!("--db needs a path"))?,
                ));
            }
            "--bootstrap" => {
                for a in args
                    .next()
                    .ok_or_else(|| anyhow!("--bootstrap needs addresses"))?
                    .split(',')
                {
                    if let Ok(addr) = a.trim().parse() {
                        bootstrap.push(addr);
                    }
                }
            }
            "--channels" => {
                served = parse_channels(
                    &args.next().ok_or_else(|| anyhow!("--channels needs ids"))?,
                );
            }
            other => return Err(anyhow!("unknown argument: {other}")),
        }
    }

    // --- Identity: restore or create -------------------------------------
    let (identity, mnemonic_text) = match &mnemonic {
        Some(m) => {
            let gi = identity_from_mnemonic(m, None).context("invalid mnemonic")?;
            (gi.identity, gi.mnemonic)
        }
        None => {
            let gi = generate_identity().context("generate identity")?;
            (gi.identity, gi.mnemonic)
        }
    };

    // --- Store -----------------------------------------------------------
    let store = match &db_path {
        Some(p) => Store::open(p).context("open store")?,
        None => Store::open_in_memory()?,
    };
    let store = Arc::new(store);

    let self_pub = identity.public_key();
    let self_id = identity.fingerprint();
    let npub = encode_npub(&self_pub).context("encode npub")?;

    println!("NekoChannelProject node starting");
    println!("  node id : {}", self_id.to_hex());
    println!("  pubkey  : {npub}");
    println!("  listen  : {listen}");
    if served.is_empty() {
        println!("  channels: (none — this node relays only)");
    } else {
        println!(
            "  channels: {}",
            served
                .iter()
                .map(|c| c.to_hex())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if mnemonic.is_none() {
        println!();
        println!("  *** recovery phrase (write this down; it is your only backup) ***");
        println!("  {mnemonic_text}");
        println!("  *** do not share it; it unlocks your identity ***");
        println!();
    }

    // --- Node core + transport ------------------------------------------
    let mut cfg = NodeConfig::default();
    cfg.listen_addr = listen;
    cfg.bootstrap = bootstrap.clone();
    let core = Arc::new(std::sync::Mutex::new(NodeCore::new(
        identity,
        listen,
        served,
        store,
        cfg,
    )));
    core.lock().unwrap().set_bootstrap(bootstrap);

    let shutdown = Arc::new(tokio::sync::Notify::new());
    {
        let s = shutdown.clone();
        tokio::spawn(async move {
            tokio::signal::ctrl_c().await.ok();
            s.notify_waiters();
        });
    }

    // Background: periodic status + keepalive pump.
    {
        let core = Arc::clone(&core);
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            loop {
                tokio::select! {
                    _ = shutdown.notified() => break,
                    _ = ticker.tick() => {
                        let peers = core.lock().unwrap().peer_count();
                        tracing::info!(target: "ncp", "peers connected: {peers}");
                    }
                }
            }
        });
    }

    run_node(listen, core, shutdown).await?;
    println!("ncpd stopped");
    Ok(())
}
