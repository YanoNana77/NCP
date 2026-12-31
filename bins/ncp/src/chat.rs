//! Interactive chat REPL for the `ncp` client.
//!
//!   ncp chat --mnemonic "word word ..." [--listen ADDR] [--db PATH] [--bootstrap A,B]
//!
//! Starts a node and drops you into a chat prompt. Two message modes are
//! supported, exactly like ordinary chat software:
//!
//!   * **Channel chat** — `send` broadcasts a message to everyone on a channel
//!     (one-to-many). Private channels encrypt with the channel key.
//!   * **Direct chat**  — `dm` sends an end-to-end encrypted 1:1 message to one
//!     person (their X25519 sealing key, shown by `ncp info`).
//!
//! Everything runs in a single task: one `tokio::select!` loop reads stdin,
//! ticks the UDP socket, and flushes keepalives, so inbound messages and command
//! output never interleave badly and we never need a `Send` boundary (the loop is
//! awaited directly, exactly like `ncpd` runs `run_node`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use ncp_crypto::addr::encode_npub;
use ncp_node::chat::{self, channel_label, format_receipt};
use ncp_node::{NodeConfig, NodeCore, Outgoing, UdpTransport};
use ncp_store::Store;
use ncp_types::id::{ChannelId, Id32};
use tokio::io::AsyncBufReadExt;

/// A command typed at the REPL.
enum ReplCmd {
    Help,
    Id,
    Channels,
    Join { name: String, key: Option<String> },
    Leave { name: String },
    Current { name: String },
    Send { channel: Option<String>, text: String },
    Direct { xpub: String, text: String },
    History { channel: Option<String> },
    Peers,
    Quit,
}

/// Parse one REPL line into a command.
fn parse_line(line: &str) -> Option<ReplCmd> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let mut it = line.splitn(2, char::is_whitespace);
    let cmd = it.next().unwrap_or("");
    let rest = it.next().unwrap_or("").trim();
    match cmd {
        "help" | "?" => Some(ReplCmd::Help),
        "id" => Some(ReplCmd::Id),
        "channels" | "ch" => Some(ReplCmd::Channels),
        "join" | "sub" => {
            let mut p = rest.splitn(2, char::is_whitespace);
            let name = p.next()?.to_string();
            let key = p.next().map(str::to_string).filter(|s| !s.is_empty());
            Some(ReplCmd::Join { name, key })
        }
        "leave" | "uns" => Some(ReplCmd::Leave { name: rest.to_string() }),
        "current" | "use" => Some(ReplCmd::Current { name: rest.to_string() }),
        "send" | "s" => {
            // `send <text>` uses the current channel; `send <chan> <text>` targets one.
            let mut p = rest.splitn(2, char::is_whitespace);
            let first = p.next().unwrap_or("").to_string();
            let second = p.next().unwrap_or("").to_string();
            if second.is_empty() {
                Some(ReplCmd::Send { channel: None, text: first })
            } else {
                Some(ReplCmd::Send { channel: Some(first), text: second })
            }
        }
        "dm" | "direct" => {
            let mut p = rest.splitn(2, char::is_whitespace);
            let xpub = p.next()?.to_string();
            let text = p.next().unwrap_or("").to_string();
            Some(ReplCmd::Direct { xpub, text })
        }
        "history" | "hist" => {
            let name = if rest.is_empty() { None } else { Some(rest.to_string()) };
            Some(ReplCmd::History { channel: name })
        }
        "peers" => Some(ReplCmd::Peers),
        "quit" | "exit" | "q" => Some(ReplCmd::Quit),
        _ => Some(ReplCmd::Help),
    }
}

fn resolve_channel(name: &str) -> ChannelId {
    ChannelId::from_hex(name).unwrap_or_else(|_| ChannelId::sha256(name.as_bytes()))
}

fn parse_key_hex(hexkey: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hexkey.trim()).context("key must be hex")?;
    if bytes.len() != 32 {
        return Err(anyhow!("channel key must be 32 bytes (64 hex chars)"));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&bytes);
    Ok(k)
}

/// Start the interactive chat session.
pub async fn run_chat(
    listen: SocketAddr,
    mnemonic: Option<String>,
    bootstrap: Vec<SocketAddr>,
    db_path: Option<PathBuf>,
    served: Vec<ChannelId>,
) -> Result<()> {
    // --- identity + store --------------------------------------------------
    let gi = match &mnemonic {
        Some(m) => ncp_crypto::identity_from_mnemonic(m, None).context("invalid mnemonic")?,
        None => ncp_crypto::generate_identity().context("generate identity")?,
    };
    let identity = gi.identity;
    let store = match &db_path {
        Some(p) => Arc::new(Store::open(p).context("open store")?),
        None => Arc::new(Store::open_in_memory()?),
    };

    let self_pub = identity.public_key();
    let self_id = identity.fingerprint();
    let npub = encode_npub(&self_pub).context("encode npub")?;

    // --- core + transport --------------------------------------------------
    let mut cfg = NodeConfig::default();
    cfg.listen_addr = listen;
    cfg.bootstrap = bootstrap.clone();
    let core = Arc::new(std::sync::Mutex::new(NodeCore::new(
        identity.clone(),
        listen,
        served,
        store,
        cfg,
    )));
    core.lock().unwrap().set_bootstrap(bootstrap.clone());

    let mut transport = UdpTransport::bind(listen, core.clone()).await?;
    let local = transport.local_addr();

    println!("NekoChannelProject · chat");
    println!("  pubkey (npub): {npub}");
    println!("  node id      : {}", self_id.to_hex());
    println!("  x25519 pub   : {}", Id32::new(identity.sealing_public()).to_hex());
    println!("  listen       : {local}");
    println!();
    print_help();
    println!();

    let mut current: Option<ChannelId> = None;
    let mut ticker = tokio::time::interval(Duration::from_millis(500));

    // Startup: initiate HELLO handshakes to bootstrap peers. (Materialize the
    // target list first so the lock guard is dropped before any `.await`.)
    let targets = core.lock().unwrap().bootstrap_targets();
    for t in targets {
        let hello = { core.lock().unwrap().hello_to(t) };
        let _ = transport.send(t, &hello.wire).await;
    }

    // --- single-task loop: stdin + socket + keepalive ----------------------
    let stdin = tokio::io::stdin();
    let mut reader = tokio::io::BufReader::new(stdin);
    let mut line_buf = String::new();
    loop {
        tokio::select! {
            maybe_line = read_line(&mut reader, &mut line_buf) => {
                match maybe_line {
                    Ok(Some(line)) => {
                        if matches!(parse_line(&line), Some(ReplCmd::Quit)) {
                            break;
                        }
                        if let Some(cmd) = parse_line(&line) {
                            let (outgoings, lines) = execute_command(&core, &mut current, cmd);
                            for o in outgoings {
                                let _ = transport.send(o.addr, &o.wire).await;
                            }
                            for l in lines {
                                println!("{l}");
                            }
                        }
                    }
                    Ok(None) => break, // EOF (Ctrl-D)
                    Err(_) => break,
                }
            }
            // Periodic: advance the clock, keepalive/retry handshake, flush any
            // inbound messages.
            _ = ticker.tick() => {
                let outs = {
                    let mut c = core.lock().unwrap();
                    let outs = c.heartbeat();
                    drop(c);
                    outs
                };
                for o in outs {
                    let _ = transport.send(o.addr, &o.wire).await;
                }
                flush_inbound(&core);
            }
            // An inbound frame from the network.
            res = transport.tick() => {
                if let Err(_) = res {
                    let _ = tokio::time::sleep(Duration::from_millis(5)).await;
                }
                flush_inbound(&core);
            }
        }
    }
    Ok(())
}

/// Print any ready inbound messages from the core's outbox.
fn flush_inbound(core: &Arc<std::sync::Mutex<NodeCore>>) {
    let receipts = core.lock().unwrap().drain_outbox();
    for r in &receipts {
        println!("{}", format_receipt(r));
    }
}

/// Execute one REPL command against the core, returning the wire outgoings to
/// flush to the network and the lines to print (command results). Inbound
/// messages are surfaced separately via the outbox.
fn execute_command(
    core: &Arc<std::sync::Mutex<NodeCore>>,
    current: &mut Option<ChannelId>,
    cmd: ReplCmd,
) -> (Vec<Outgoing>, Vec<String>) {
    let mut lines = Vec::new();
    let mut outgoings = Vec::new();
    match cmd {
        ReplCmd::Help => {
            lines.push(WELCOME_LINE.to_string());
        }
        ReplCmd::Id => {
            let c = core.lock().unwrap();
            let npub = encode_npub(&c.self_pubkey()).unwrap_or_default();
            lines.push(format!("  pubkey (npub): {npub}"));
            lines.push(format!("  node id      : {}", c.self_id().to_hex()));
            lines.push(format!("  x25519 pub   : {}", Id32::new(c.self_pubkey()).to_hex()));
        }
        ReplCmd::Channels => {
            let c = core.lock().unwrap();
            let chans = c.subscribed_channels();
            if chans.is_empty() {
                lines.push("  (no channels joined — use `join <name>`)".to_string());
            } else {
                for ch in chans {
                    let locked = if c.imported(ch) { " 🔒" } else { "" };
                    lines.push(format!("  {}  {}{}", channel_label(ch), ch.to_hex(), locked));
                }
            }
        }
        ReplCmd::Join { name, key } => {
            let ch = resolve_channel(&name);
            let keyval = match key {
                Some(h) => match parse_key_hex(&h) {
                    Ok(k) => {
                        core.lock().unwrap().import_channel_key(ch, k);
                        Some(k)
                    }
                    Err(e) => {
                        lines.push(format!("  ⚠ could not import key: {e}"));
                        None
                    }
                },
                None => None,
            };
            core.lock().unwrap().join_channel(ch, keyval);
            *current = Some(ch);
            lines.push(format!("  joined channel {} ({})", channel_label(ch), ch.to_hex()));
        }
        ReplCmd::Leave { name } => {
            let ch = resolve_channel(&name);
            core.lock().unwrap().leave_channel(ch);
            if Some(ch) == current.as_ref().copied() {
                *current = None;
            }
            lines.push(format!("  left channel {}", channel_label(ch)));
        }
        ReplCmd::Current { name } => {
            let ch = resolve_channel(&name);
            *current = Some(ch);
            lines.push(format!("  current channel: {}", channel_label(ch)));
        }
        ReplCmd::Send { channel, text } => {
            let ch = match channel {
                Some(n) => {
                    let c = resolve_channel(&n);
                    *current = Some(c);
                    c
                }
                None => match current {
                    Some(c) => *c,
                    None => {
                        lines.push("  no current channel — use `join <name>` or `send <name> <text>`".to_string());
                        return (outgoings, lines);
                    }
                },
            };
            match core.lock().unwrap().send_channel_message(ch, &text) {
                Ok(res) => {
                    outgoings.extend(res.outgoings);
                    lines.push(format!("  ✓ sent to {} peer(s) on {}", res.delivered_to, channel_label(ch)));
                }
                Err(e) => lines.push(format!("  ✗ send failed: {e}")),
            }
        }
        ReplCmd::Direct { xpub, text } => {
            let xbytes = match hex::decode(xpub.trim()) {
                Ok(b) if b.len() == 32 => {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&b);
                    k
                }
                _ => {
                    lines.push("  ✗ dm needs the recipient's 32-byte x25519 sealing key (hex), from `ncp info`".to_string());
                    return (outgoings, lines);
                }
            };
            // Deliver to all connected (synced) peers; the true recipient accepts,
            // others drop it. In a direct two-node link this reaches them.
            let targets: Vec<SocketAddr> = core
                .lock()
                .unwrap()
                .synced_peers()
                .into_iter()
                .map(|s| s.addr)
                .collect();
            match core.lock().unwrap().send_direct_message(xbytes, &text, targets) {
                Ok(res) => {
                    outgoings.extend(res.outgoings);
                    lines.push(format!("  ✓ dm sent to {} peer(s)", res.delivered_to));
                }
                Err(e) => lines.push(format!("  ✗ dm failed: {e}")),
            }
        }
        ReplCmd::History { channel } => {
            let ch = match channel {
                Some(n) => resolve_channel(&n),
                None => match current {
                    Some(c) => *c,
                    None => {
                        lines.push("  no current channel — specify `history <name>`".to_string());
                        return (outgoings, lines);
                    }
                },
            };
            let (hist, me) = {
                let c = core.lock().unwrap();
                let hist = chat::channel_history(
                    &c.store(),
                    c.identity_for_history(),
                    c.channel_key_states(),
                    ch,
                    50,
                )
                .unwrap_or_default();
                (hist, c.self_pubkey())
            };
            if hist.is_empty() {
                lines.push(format!("  (no messages on {})", channel_label(ch)));
            } else {
                lines.push(format!("  history for {}:", channel_label(ch)));
                for r in &hist {
                    let mut r = r.clone();
                    r.author_is_self = r.author_pk == me;
                    lines.push(format!("    {}", format_receipt(&r)));
                }
            }
        }
        ReplCmd::Peers => {
            let peers = core.lock().unwrap().synced_peers();
            if peers.is_empty() {
                lines.push("  (no peers connected)".to_string());
            } else {
                for p in peers {
                    let id = p.node_id.map(|n| n.to_hex()).unwrap_or_else(|| "?".to_string());
                    let short = &id[..id.len().min(12)];
                    lines.push(format!("  {}  {}  (serves {} chan(s))", p.addr, short, p.channels.len()));
                }
            }
        }
        ReplCmd::Quit => {}
    }
    (outgoings, lines)
}

// --- helpers ---------------------------------------------------------------

const WELCOME_LINE: &str = "\
Commands: help · id · channels · join <name> [keyhex] · leave <name> · current <name> \
· send [<name>] <text> · dm <x25519keyhex> <text> · history [name] · peers · quit";

fn print_help() {
    println!(
        "Type a message to send on the current channel, or a command:\n\
         \x20 join <name> [keyhex]   join a channel (optionally import its private key)\n\
         \x20 leave <name>           leave a channel\n\
         \x20 send [<name>] <text>   send a message (on the current channel, or a named one)\n\
         \x20 dm <x25519key> <text>  send an encrypted direct message to one person\n\
         \x20 history [name]         show recent messages\n\
         \x20 channels / peers / id  show joined channels, connected peers, your identity\n\
         \x20 help / quit"
    );
}

async fn read_line(
    reader: &mut tokio::io::BufReader<tokio::io::Stdin>,
    buf: &mut String,
) -> std::io::Result<Option<String>> {
    buf.clear();
    let n = reader.read_line(buf).await?;
    if n == 0 {
        return Ok(None); // EOF
    }
    Ok(Some(buf.clone()))
}
