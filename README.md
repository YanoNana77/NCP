# NekoChannelProject (Nちゃんねる)

*NCP is a future oriented chat software!*

Keyless, decentralized channel chat over a Kademlia DHT with end-to-end encryption.
Your private key *is* your identity — no accounts, no servers.

#### This is an experimental program.**

## Contents

- `bin/ncpd` — the node daemon (runs a full DHT node, UDP transport).
- `bin/ncp`  — the command-line client (identity management + interactive chat).

Both are statically-linked, single-file, no runtime dependencies.

## Quick start

### 1. Generate an identity (write down the recovery phrase!)

```sh
bin/ncp gen
```

This prints a 24-word BIP-39 recovery phrase and your public key (`npub1...`).
**The phrase is the ONLY way to recover your identity if you lose it — store it safe.**

### 2. Run a node

```sh
# New node (prints a fresh recovery phrase):
bin/ncpd --listen 0.0.0.0:5000

# Or restore an existing identity:
bin/ncpd --listen 0.0.0.0:5000 --mnemonic "word word ... word"

# With a persistent database and a channel it serves:
bin/ncpd --listen 0.0.0.0:5000 --db ./ncp.db --channels <hex-channel-id>

# As a relay that bootstraps to a known peer:
bin/ncpd --listen 0.0.0.0:5000 --bootstrap 1.2.3.4:5000
```

### 3. Chat

Two messaging modes share one pipeline — broadcast to a channel, or a 1:1 direct
message. Start an interactive chat session:

```sh
bin/ncp chat --listen 0.0.0.0:5000 --mnemonic "word word ... word"
# or, to also serve/anchor a channel:
bin/ncp chat --listen 0.0.0.0:5000 --channels <hex-channel-id> --bootstrap 1.2.3.4:5000
```

Inside the REPL:

```
join <name> [keyhex]   join a channel (optionally import its private key)
leave <name>           leave a channel
send [<name>] <text>   broadcast a message to everyone on the channel (1 → many)
dm <x25519key> <text>  send an end-to-end encrypted direct message to one person
history [name]         show recent messages on the channel
channels / peers / id  show joined channels, connected peers, your identity
help / quit
```

- **Channel chat** — `send` broadcasts to every peer serving/subscribed on the
  channel. A *private* channel (imported with its key) is sealed with an AEAD
  group key; a *public* channel is cleartext.
- **Direct chat** — `dm` HPKE-seals the text to the recipient's X25519 sealing
  key (shown by `ncp info` / the chat banner) so only they can open it. Both
  parties render the conversation under one shared, order-independent id.

Quick quick two-node demo:

```sh
# Terminal 1 — Alice, serving a public channel "mychan":
bin/ncp chat --listen 0.0.0.0:5001 --channels mychan

# Terminal 2 — Bob, serving the same channel, connecting to Alice:
bin/ncp chat --listen 0.0.0.0:5002 --channels mychan --bootstrap 127.0.0.1:5001
```

In Alice's terminal: `join mychan` then `send hello bob`. Bob sees it arrive.

## Handy client commands

```sh
bin/ncp gen                          # generate a new identity
bin/ncp info [--mnemonic "word ..."] # show derived keys / node id / x25519 key
bin/ncp addr --pubkey <hex-or-npub>  # encode/decode an address
bin/ncp run  --listen 0.0.0.0:5000   # start a node (same as ncpd)
bin/ncp chat --listen 0.0.0.0:5000   # start an interactive chat session
bin/ncp ping 1.2.3.4:5000            # keepalive ping to a peer (reports RTT)
```

## Options reference

**ncpd**
| flag | meaning |
|---|---|
| `--listen ADDR` | UDP bind address (default `0.0.0.0:5000`) |
| `--mnemonic WORDS` | restore identity from a BIP-39 phrase |
| `--db PATH` | SQLite database file (default: in-memory) |
| `--bootstrap ADDR,...` | bootstrap node endpoints |
| `--channels ID,...` | channel ids this node serves/anchors |
| `--help` | show help |

**ncp chat** — same flags as `ncpd` plus `--mnemonic`, and the interactive REPL
commands listed under *Chat* above.

**ncp** subcommands: `gen`, `info`, `addr`, `run`, `chat`, `ping`, `help`.

## Two-node demo (local)

```sh
# Terminal 1 — a node that waits for inbound connections:
bin/ncpd --listen 127.0.0.1:5001 --mnemonic "alpha shrug mercy ... wing"

# Terminal 2 — a node that connects to the first:
bin/ncp run --listen 127.0.0.1:5002 --mnemonic "alpha shrug mercy ... wing" --bootstrap 127.0.0.1:5001
```

Both logs will show `peers connected: 1` once the signed HELLO handshake completes.

## Notes

- **NAT hole-punching is not wired yet** — direct IPv6 / public-IPv4 UDP works;
  the relay/bootstrap path is what to use across NATs for now.
- Identity material never leaves the machine; nothing is uploaded.
- Ctrl-C stops a running node cleanly.

## Build from source

```sh
cargo build --release --bins   # produces ./target/release/ncpd and ./ncp
```

Requires the Rust toolchain (rustc/cargo 1.101+). See the workspace `design.md`
for the full architecture and threat model.

You can get more information on https://yanonana-tech.org
*This project uses AI tools.*

Licensed by GPL-v3.
