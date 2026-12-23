#!/usr/bin/env python3
"""
sas_bittensor — Bittensor-specific detectors for the SAS.

Adds to the SAS outbound scan, without modifying sas.py:

  secret (BLOCKED)
    bip39_mnemonic      12/15/18/21/24 BIP39 words whose checksum is valid
    bittensor_keyfile   hotkey JSON fields (secretPhrase, secretSeed, privateKey)
    encrypted_coldkey   encrypted coldkey blob ($NACL / $ANSIBLE_VAULT header)

  sensitive (PENDING, human decides)
    possible_mnemonic   12+ consecutive BIP39 words, checksum not valid
    ss58_address        Substrate/Bittensor address with a valid SS58 checksum
    bittensor_wallet_path  ~/.bittensor/wallets/... or coldkey / hotkey file names

Values are never returned: only type and position (same rule as sas.py).

Usage:
  python3 sas_bittensor.py out PATH     # same as sas.py out, plus these detectors
  python3 sas_bittensor.py scan PATH    # print findings only, no journal, no decision
  python3 sas_bittensor.py <any other sas.py command>

Standard library only. No network.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
WORDLIST_FILE = HERE / "bip39_english.txt"
# Reference fingerprint of the official BIP39 English list (2048 words).
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

MNEMONIC_LENGTHS = (24, 21, 18, 15, 12)
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# ---------------------------------------------------------------------------
# Word list (integrity-checked)
# ---------------------------------------------------------------------------

def load_wordlist(path: Path = WORDLIST_FILE) -> list[str]:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != WORDLIST_SHA256:
        raise RuntimeError(
            f"bip39 word list fingerprint mismatch ({digest[:12]}…): refusing to run"
        )
    words = data.decode("ascii").split()
    if len(words) != 2048:
        raise RuntimeError("bip39 word list must contain 2048 words")
    return words


WORDS = load_wordlist()
WORD_INDEX = {w: i for i, w in enumerate(WORDS)}


# ---------------------------------------------------------------------------
# BIP39
# ---------------------------------------------------------------------------

def bip39_checksum_ok(words: list[str]) -> bool:
    """True if the words form a valid BIP39 mnemonic (English)."""
    n = len(words)
    if n not in MNEMONIC_LENGTHS:
        return False
    try:
        bits = "".join(format(WORD_INDEX[w], "011b") for w in words)
    except KeyError:
        return False
    checksum_len = n // 3
    entropy_bits = bits[:-checksum_len]
    entropy = int(entropy_bits, 2).to_bytes(len(entropy_bits) // 8, "big")
    expected = format(hashlib.sha256(entropy).digest()[0], "08b")[:checksum_len]
    return bits[-checksum_len:] == expected


# A "word token" is a run of lowercase letters. Separators between words may be
# spaces, newlines, commas, or numbering like "1." / "2)" — common in backups.
WORD_TOKEN_RE = re.compile(r"[A-Za-z]+")
SEPARATOR_RE = re.compile(r"^[\s,;:.\-–—()\[\]]*(?:\d{1,2}[.)\]:-][\s]*)?$")


def _bip39_runs(text: str) -> list[list[re.Match[str]]]:
    """Runs of consecutive BIP39 words, separated only by separators."""
    runs: list[list[re.Match[str]]] = []
    current: list[re.Match[str]] = []
    last_end = 0
    for m in WORD_TOKEN_RE.finditer(text):
        word = m.group().lower()
        gap = text[last_end:m.start()]
        joined = bool(current) and SEPARATOR_RE.match(gap) is not None
        if word in WORD_INDEX:
            if joined:
                current.append(m)
            else:
                if len(current) >= 12:
                    runs.append(current)
                current = [m]
        else:
            if len(current) >= 12:
                runs.append(current)
            current = []
        last_end = m.end()
    if len(current) >= 12:
        runs.append(current)
    return runs


def scan_mnemonics(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for run in _bip39_runs(text):
        words = [m.group().lower() for m in run]
        found_valid = False
        leftover_start: int | None = None
        i = 0
        while i < len(words):
            matched = False
            for n in MNEMONIC_LENGTHS:
                if i + n <= len(words) and bip39_checksum_ok(words[i:i + n]):
                    findings.append({
                        "type": "bip39_mnemonic",
                        "kind": "secret",
                        "start": run[i].start(),
                        "end": run[i + n - 1].end(),
                    })
                    found_valid = True
                    matched = True
                    i += n
                    break
            if not matched:
                if leftover_start is None:
                    leftover_start = i
                i += 1
                continue
            if leftover_start is not None and matched and i - n - leftover_start >= 12:
                findings.append({"type": "possible_mnemonic", "kind": "sensitive",
                                 "start": run[leftover_start].start(),
                                 "end": run[i - n - 1].end()})
            leftover_start = None
        if found_valid and leftover_start is not None and len(words) - leftover_start >= 12:
            findings.append({"type": "possible_mnemonic", "kind": "sensitive",
                             "start": run[leftover_start].start(), "end": run[-1].end()})
        if not found_valid:
            findings.append({
                "type": "possible_mnemonic",
                "kind": "sensitive",
                "start": run[0].start(),
                "end": run[-1].end(),
            })
    return findings


# ---------------------------------------------------------------------------
# SS58 addresses
# ---------------------------------------------------------------------------

SS58_CANDIDATE_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{46,50}\b")


def b58decode(s: str) -> bytes:
    num = 0
    for ch in s:
        num = num * 58 + BASE58_ALPHABET.index(ch)
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = BASE58_ALPHABET[rem] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def _ss58_hash(payload: bytes) -> bytes:
    return hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()


def ss58_encode(public_key: bytes, prefix: int = 42) -> str:
    """Encode a 32-byte public key (simple prefixes < 64 only)."""
    if len(public_key) != 32 or not 0 <= prefix < 64:
        raise ValueError("32-byte key and prefix < 64 required")
    payload = bytes([prefix]) + public_key
    return b58encode(payload + _ss58_hash(payload)[:2])


def ss58_valid(address: str) -> bool:
    """True if the string is a 32-byte-account SS58 address with a valid checksum."""
    try:
        raw = b58decode(address)
    except ValueError:
        return False
    if len(raw) == 35 and raw[0] < 64:          # 1-byte prefix + 32 + 2
        payload, check = raw[:33], raw[33:]
    elif len(raw) == 36 and raw[0] & 0xC0 == 0x40:       # 2-byte prefix + 32 + 2
        payload, check = raw[:34], raw[34:]
    else:
        return False
    return _ss58_hash(payload)[:2] == check


def scan_ss58(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for m in SS58_CANDIDATE_RE.finditer(text):
        if ss58_valid(m.group()):
            findings.append({
                "type": "ss58_address",
                "kind": "sensitive",
                "start": m.start(),
                "end": m.end(),
            })
    return findings


# ---------------------------------------------------------------------------
# Wallet files and paths
# ---------------------------------------------------------------------------

KEYFILE_FIELD_RE = re.compile(
    r'"(?:secretPhrase|secretSeed|privateKey)"\s*:\s*"[^"]{8,}"'
)
ENCRYPTED_COLDKEY_RE = re.compile(r"\$(?:NACL|ANSIBLE_VAULT)")
WALLET_PATH_RE = re.compile(
    r"(?:\.bittensor[/\\]wallets\b[^\s\"']*)"
    r"|(?:[/\\]coldkey(?:pub\.txt)?(?![\w.-]))"
    r"|(?:\bcoldkeypub\.txt(?![\w.-]))"
)


def scan_wallet_files(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for m in KEYFILE_FIELD_RE.finditer(text):
        findings.append({"type": "bittensor_keyfile", "kind": "secret",
                         "start": m.start(), "end": m.end()})
    for m in ENCRYPTED_COLDKEY_RE.finditer(text):
        findings.append({"type": "encrypted_coldkey", "kind": "secret",
                         "start": m.start(), "end": m.end()})
    for m in WALLET_PATH_RE.finditer(text):
        findings.append({"type": "bittensor_wallet_path", "kind": "sensitive",
                         "start": m.start(), "end": m.end()})
    return findings


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def scan_bittensor(text: str) -> list[dict[str, Any]]:
    return scan_mnemonics(text) + scan_wallet_files(text) + scan_ss58(text)


def enable(sas_module: Any) -> None:
    """Make sas.scan_outbound also run the Bittensor detectors. Idempotent."""
    original = sas_module.scan_outbound
    if getattr(original, "_with_bittensor", False):
        return

    def scan_outbound(text: str) -> list[dict[str, Any]]:
        return original(text) + scan_bittensor(text)

    scan_outbound._with_bittensor = True  # type: ignore[attr-defined]
    sas_module.scan_outbound = scan_outbound


def _print_scan(path: Path) -> int:
    text = path.read_bytes().decode("utf-8", errors="replace")
    findings = scan_bittensor(text)
    if not findings:
        print(f"no Bittensor finding in {path}")
        return 0
    for f in findings:
        print(f"{f['kind']:9}  {f['type']:22}  chars {f['start']}-{f['end']}")
    return 2 if any(f["kind"] == "secret" for f in findings) else 3


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] == "scan":
        return _print_scan(Path(argv[1]))
    sys.path.insert(0, str(HERE))
    import sas  # noqa: E402  (the SAS core, unchanged)
    enable(sas)
    return sas.main(argv)


if __name__ == "__main__":
    sys.exit(main())
