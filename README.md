# SAS Agent Gate

**A local, default-deny gate between an AI agent and the world — with a tamper-evident, signed journal.**

> "The gate decides, the journal keeps the trace."

2026 Bittensor Global Hackathon (HackQuest) — Track: **Developer Tools & Infrastructure** — Checkpoint 2 prototype.

AI agents read files, call tools and send data out, often with nobody watching. Every text or file that enters or leaves the agent goes through the gate. Each decision becomes one JSON line whose `prev` field is the SHA-256 of the previous line. Nothing leaves without a human `approve`. A secret is `BLOCKED` and can never be approved.

## Pre-existing work — disclosure

- The idea of an entry/exit gate for AI agents comes from **Somben**, an agentic AI system the author has been building for about a year (GitHub organization **Somben-AI**).
- The author currently has no access to that organization: access is withheld at the platform's discretion, for reasons still pending.
- None of Somben's code is included here. **All code in this repository was written during the hackathon, on 23 Dec 2026.** Git history starts with this submission.

## Rules

- Default deny: an outbound item with no secret is `PENDING`, never `APPROVED` on its own.
- Local only: Python standard library, no API, no cloud, no network call.
- No real secret in the code, tests or demo. Test values are public test vectors or random fakes.
- The demo writes only to `demo_run/` and never touches the real journal.

## Quick start

```bash
python3 sas.py demo          # or ./demo.sh
python3 test_sas.py          # 18 core tests
python3 test_sas_bittensor.py  # 10 Bittensor tests
```

Requires Python 3.10+. No dependency to install.

## Commands

| Command | Effect |
|---|---|
| `python3 sas.py out PATH` | Outbound: secret → BLOCKED, otherwise PENDING |
| `python3 sas.py in PATH` | Inbound: script / injection / binary → BLOCKED, otherwise quarantine + PENDING |
| `python3 sas.py approve ID` | Approves only if the journal says PENDING and the file fingerprint has not changed |
| `python3 sas.py deny ID` | Denies a PENDING item found in the journal |
| `python3 sas.py init` | Creates the salt. The passphrase is typed twice, hidden, and never stored |
| `python3 sas.py verify` | Recomputes the chain, checks the HMAC of every line and of `sas_journal.head` |
| `python3 sas.py verify --require-mac` | Also fails if the journal is not signed |
| `python3 sas.py verify --head HEX` | Compares with a head value kept **off this machine** |
| `python3 sas.py status` | Lists pending items |
| `python3 sas_bittensor.py out PATH` | Same as `sas.py out`, plus the Bittensor detectors |
| `python3 sas_bittensor.py scan PATH` | Shows Bittensor findings only, no journal |

## Detection

**Outbound, BLOCKED:** tokens (`ghp_`, `github_pat_`, `sk-`, `sk-proj-`, `sk-ant-`, `AKIA`, Slack, Google), JWT, `password=` / `api_key=` assignments, PEM private keys, card numbers (Luhn).

**Outbound, PENDING:** e-mail addresses, IPv4 addresses (private ones included), sensitive file names (`.env`, `credentials`…), and everything else.

**Inbound, BLOCKED:** script extensions, ELF and PE magic bytes, prompt injection (English and French), hidden characters (zero-width, bidi U+202A–U+202E / U+2066–U+2069, tags U+E0000–U+E007F).

The journal never stores a secret value: type and position only.

## Bittensor integration

`sas_bittensor.py` adds detectors that stop an agent from leaking wallet material. It plugs into `sas.py` without modifying it.

| Finding | Verdict | How |
|---|---|---|
| BIP39 recovery phrase (12–24 words) | **BLOCKED** | Words from the official English list **and a valid BIP39 checksum**, so ordinary English text is not flagged. Works with spaces, new lines, commas, numbering, capitals. |
| Hotkey file fields (`secretPhrase`, `secretSeed`) | **BLOCKED** | JSON field detection |
| Encrypted coldkey (`$NACL`, legacy `$ANSIBLE_VAULT`) | **BLOCKED** | Header detection — an encrypted coldkey can still be brute-forced offline |
| 12+ BIP39 words, bad checksum | PENDING | Possible phrase, human decides |
| SS58 address | PENDING | Valid blake2b checksum required (1- and 2-byte prefixes) |
| `~/.bittensor/wallets/…`, `coldkeypub.txt` | PENDING | Path detection |

The BIP39 word list (`bip39_english.txt`) is checked against its known SHA-256 at load time; a modified list is refused.

**Roadmap:** anchor the journal head on Bittensor testnet, so that rewriting history is detectable even by someone who controls the disk; then per-agent signatures with Bittensor keypairs, so that every action is attributable to one agent.

## Threat model: "someone controls the disk"

The chain detects a line modified, inserted or deleted **in the middle**, and an emptied journal while `sas_journal.head` still exists.

On its own it does **not** detect an attacker who rewrites both the journal and `sas_journal.head`, since both are on the same disk. Defences in this prototype:

1. **HMAC.** `python3 sas.py init` enables signing. The passphrase is read only through a hidden prompt (`getpass`), never from an environment variable or the command line, and stretched with `scrypt` and a salt (`sas_journal.salt`). The salt may stay on disk; the passphrase and derived key never do. Every line and the head file carry a MAC. A wrong passphrase is refused **before anything is written**.
2. **Downgrade detection.** If the salt is deleted and the journal rewritten without MACs, `verify` reports "journal NOT signed"; `verify --require-mac` fails.
3. **Offline anchor.** `verify` prints `head=…`. Copy it somewhere else (paper, USB key, another machine). Later, `verify --head <value>` detects even a full rewrite.
4. **Next:** a public anchor on Bittensor testnet (roadmap above).

## Limits

- Not an antivirus: only ELF/PE magic bytes, no binary content analysis.
- Bittensor detectors cover the English BIP39 list only.
- Known edge case: using the gate unsigned, then running `init`, makes `verify` fail on the old unsigned lines. Run `init` first.
- Non-text outbound files are read with unreadable bytes replaced, then set to PENDING (never sent automatically).

## Files

`sas.py` (core) · `sas_bittensor.py` (Bittensor detectors) · `test_sas.py`, `test_sas_bittensor.py` (tests) · `demo.sh` · `bip39_english.txt` · `RESULTATS-v3.md` (test results and SHA-256 of each file) · `LICENSE`

## License

Copyright (C) 2026 the SAS Agent Gate authors.

This program is free software, released under the **GNU Affero General Public License v3** (AGPL-3.0-only). See `LICENSE`. Any modified version, including one offered as an online service, must stay open under the same license.
