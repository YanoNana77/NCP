//! `ncp` — the NekoChannelProject command-line client.
//!
//! A lightweight tool for identity management and quick node operations:
//!   ncp gen                 Generate a new identity (prints recovery phrase)
//!   ncp info  [--mnemonic M] Show derived public key / node id
//!   ncp addr  --pubkey PK    Encode a pubkey as npub (or decode an npub)
//!   ncp run   [OPTIONS]      Start a node (same as ncpd, foreground)
//!   ncp ping  ADDR           Send a keepalive ping to a peer and report RTT
//!
//! All identity material stays local; nothing is ever uploaded.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod chat;

use anyhow::{anyhow, Context, Result};
use ncp_crypto::addr::{decode_npub, encode_npub};
use ncp_crypto::{identity_from_mnemonic, generate_identity, Identity};
use ncp_node::{NodeConfig, NodeCore, UdpTransport};
use ncp_store::Store;
use ncp_types::id::{ChannelId, Id32};

fn banner() {
    println!("NekoChannelProject · keyless decentralized channel chat");
}

fn show_identity(id: &Identity) -> Result<()> {
    let pk = id.public_key();
    let npub = encode_npub(&pk).context("encode npub")?;
    let node_id = id.fingerprint();
    println!("  pubkey (npub): {npub}");
    println!("  node id      : {}", node_id.to_hex());
    println!("  x25519 pub   : {}", Id32::new(id.sealing_public()).to_hex());
    Ok(())
}

async fn run_node_foreground(
    listen: SocketAddr,
    mnemonic: Option<String>,
    channels: Vec<Id32>,
) -> Result<()> {
    let identity = match &mnemonic {
        Some(m) => identity_from_mnemonic(m, None).context("invalid mnemonic")?.identity,
        None => generate_identity().context("generate identity")?.identity,
    };
    let store = Arc::new(Store::open_in_memory()?);
    let mut cfg = NodeConfig::default();
    cfg.listen_addr = listen;
    let core = Arc::new(std::sync::Mutex::new(NodeCore::new(
        identity, listen, channels, store, cfg,
    )));

    let bind = UdpTransport::bind(listen, core.clone()).await?;
    println!("node bound on {}", bind.local_addr());
    println!("starting; press Ctrl-C to stop");

    let shutdown = Arc::new(tokio::sync::Notify::new());
    {
        let s = shutdown.clone();
        tokio::spawn(async move {
            tokio::signal::ctrl_c().await.ok();
            s.notify_waiters();
        });
    }

    ncp_node::run_node(listen, core, shutdown).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");

    // Find the value following a `--flag` in `args`.
    let value_after = |flag: &str| -> Option<String> {
        args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
    };

    match cmd {
        "gen" => {
            banner();
            let gi = generate_identity().context("generate identity")?;
            println!();
            show_identity(&gi.identity)?;
            println!();
            println!("  recovery phrase (BIP-39, 24 words):");
            println!("  {}", gi.mnemonic);
            println!();
            println!("  Write this down. It is the ONLY way to recover your identity.");
        }
        "info" => {
            let mnemonic = value_after("--mnemonic");
            banner();
            let identity = match &mnemonic {
                Some(m) => identity_from_mnemonic(&m, None).context("invalid mnemonic")?.identity,
                None => {
                    return Err(anyhow!("info needs --mnemonic to derive an identity"));
                }
            };
            show_identity(&identity)?;
        }
        "addr" => {
            banner();
            let pk_arg = value_after("--pubkey");
            match pk_arg {
                Some(s) if s.starts_with("npub1") => {
                    let pk = decode_npub(&s).context("decode npub")?;
                    println!("  decoded pubkey: {}", Id32::new(pk).to_hex());
                }
                Some(s) => {
                    // Treat as hex pubkey → encode.
                    let pk = Id32::from_hex(&s).context("pubkey hex")?;
                    println!("  npub: {}", encode_npub(pk.as_bytes()).context("encode")?);
                }
                None => return Err(anyhow!("addr needs --pubkey <hex-or-npub>")),
            }
        }
        "run" => {
            let mut listen: SocketAddr = "0.0.0.0:5000".parse().unwrap();
            let mut mnemonic: Option<String> = None;
            let mut channels: Vec<Id32> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" => {
                        i += 1;
                        listen = args.get(i).cloned().unwrap_or_default().parse()?;
                    }
                    "--mnemonic" => {
                        i += 1;
                        mnemonic = Some(args.get(i).cloned().ok_or_else(|| anyhow!("--mnemonic needs words"))?);
                    }
                    "--channels" => {
                        i += 1;
                        if let Some(list) = args.get(i) {
                            for c in list.split(',') {
                                if let Ok(id) = Id32::from_hex(c.trim()) {
                                    channels.push(id);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            run_node_foreground(listen, mnemonic, channels).await?;
        }
        "chat" => {
            banner();
            let mut listen: SocketAddr = "0.0.0.0:5000".parse().unwrap();
            let mut mnemonic: Option<String> = None;
            let mut db_path: Option<String> = None;
            let mut bootstrap: Vec<SocketAddr> = Vec::new();
            let mut served: Vec<ChannelId> = Vec::new();
            let mut i = 1; // skip the "chat" subcommand
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" => {
                        i += 1;
                        listen = args.get(i).cloned().unwrap_or_default().parse()?;
                    }
                    "--mnemonic" => {
                        i += 1;
                        mnemonic = Some(args.get(i).cloned().ok_or_else(|| anyhow!("--mnemonic needs words"))?);
                    }
                    "--db" => {
                        i += 1;
                        db_path = Some(args.get(i).cloned().ok_or_else(|| anyhow!("--db needs a path"))?);
                    }
                    "--bootstrap" => {
                        i += 1;
                        if let Some(list) = args.get(i) {
                            for a in list.split(',') {
                                if let Ok(addr) = a.trim().parse() {
                                    bootstrap.push(addr);
                                }
                            }
                        }
                    }
                    "--channels" => {
                        i += 1;
                        for c in args.get(i).cloned().unwrap_or_default().split(',') {
                            // Accept a hex channel id or a human name (hashed like `join`).
                            let name = c.trim();
                            if name.is_empty() {
                                continue;
                            }
                            let ch = ChannelId::from_hex(name)
                                .unwrap_or_else(|_| ChannelId::sha256(name.as_bytes()));
                            served.push(ch);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            chat::run_chat(
                listen,
                mnemonic,
                bootstrap,
                db_path.map(std::path::PathBuf::from),
                served,
            )
            .await?;
        }
        "ping" => {
            banner();
            // args[0] is the subcommand ("ping"); the target is the next token.
            let target: SocketAddr = args
                .get(1)
                .ok_or_else(|| anyhow!("ping needs a peer address like 1.2.3.4:5000"))?
                .parse()
                .context("invalid address")?;
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .context("bind")?;
            let local = sock.local_addr()?;
            println!("from {local} → {target}");
            let frame = ncp_transport::framing::Frame::from_wire(&ncp_types::wire::Wire::AppPing(1))?;
            let start = Instant::now();
            sock.send_to(&frame.encode(), target).await?;
            let mut buf = vec![0u8; 4096];
            match tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => {
                    let rt = start.elapsed();
                    let (dec, _) = ncp_transport::framing::Frame::decode(&buf[..n])?.unwrap();
                    println!("  pong received in {:.1} ms (frame type {})", rt.as_secs_f64() * 1000.0, dec.msg_type);
                }
                _ => {
                    println!("  no response within 3s (peer offline or unreachable)");
                }
            }
        }
        "help" | "--help" | "-h" | _ => {
            banner();
            println!(
                "\nCommands:\n  gen     generate a new identity\n  info    show derived keys\n  \
                 addr    encode/decode an address\n  run     start a node\n  chat    start an interactive chat session\n  \
                 ping    ping a peer"
            );
        }
        other => {
            return Err(anyhow!("unknown command: {other} (try `ncp help`)"));
        }
    }
    Ok(())
}
