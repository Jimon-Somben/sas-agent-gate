#!/usr/bin/env python3
"""Tests for sas_bittensor. Every secret below is a public test vector or random fake."""

from __future__ import annotations

import hashlib
import json
import secrets as rnd
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sas
import sas_bittensor as sb

# Official BIP39 test vectors (Trezor): publicly known, hold nothing.
VECTOR_12 = "abandon " * 11 + "about"
VECTOR_24 = "abandon " * 23 + "art"


def make_valid_mnemonic(n_words: int) -> str:
    """Random valid mnemonic, built here, never stored."""
    ent_bits = n_words * 11 - n_words // 3
    entropy = rnd.token_bytes(ent_bits // 8)
    cs = format(hashlib.sha256(entropy).digest()[0], "08b")[: n_words // 3]
    bits = "".join(format(b, "08b") for b in entropy) + cs
    return " ".join(sb.WORDS[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))


def kinds(findings, t):
    return [f["kind"] for f in findings if f["type"] == t]


def test_wordlist_integrity() -> None:
    assert len(sb.WORDS) == 2048 and sb.WORDS[0] == "abandon" and sb.WORDS[-1] == "zoo"
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "list.txt"
        bad.write_text(sb.WORDLIST_FILE.read_text().replace("zoo", "zo0"))
        try:
            sb.load_wordlist(bad)
            raise AssertionError("tampered word list accepted")
        except RuntimeError:
            pass
    print("  OK  word list fingerprint, tampered list refused")


def test_checksum() -> None:
    assert sb.bip39_checksum_ok(VECTOR_12.split())
    assert sb.bip39_checksum_ok(VECTOR_24.split())
    assert not sb.bip39_checksum_ok(("abandon " * 12).split())
    for n in sb.MNEMONIC_LENGTHS:
        assert sb.bip39_checksum_ok(make_valid_mnemonic(n).split()), n
    print("  OK  BIP39 checksum (vectors + random 12..24)")


def test_mnemonic_formats() -> None:
    m = make_valid_mnemonic(12).split()
    samples = [
        " ".join(m),
        "\n".join(m),
        ", ".join(m),
        " ".join(f"{i + 1}. {w}" for i, w in enumerate(m)),
        "seed: " + " ".join(w.upper() for w in m) + " (backup)",
    ]
    for s in samples:
        assert "secret" in kinds(sb.scan_bittensor(s), "bip39_mnemonic"), s
    print("  OK  mnemonic found with spaces, lines, commas, numbering, capitals")


def test_mnemonic_value_not_returned() -> None:
    text = "backup: " + VECTOR_12
    for f in sb.scan_bittensor(text):
        assert set(f) <= {"type", "kind", "start", "end"}
    print("  OK  findings carry type and position only")


def test_bad_checksum_is_sensitive_not_secret() -> None:
    text = "abandon " * 12
    f = sb.scan_bittensor(text)
    assert kinds(f, "possible_mnemonic") == ["sensitive"]
    assert not kinds(f, "bip39_mnemonic")
    print("  OK  12 BIP39 words with bad checksum -> sensitive")


def test_prose_no_false_positive() -> None:
    prose = (
        "Meeting notes: we agreed to review the prototype next week, then "
        "prepare the documentation and the demo video for the hackathon jury."
    )
    assert sb.scan_bittensor(prose) == []
    print("  OK  ordinary English prose -> nothing")


def test_ss58() -> None:
    pk = rnd.token_bytes(32)
    addr = sb.ss58_encode(pk, 42)
    assert addr.startswith("5") and sb.ss58_valid(addr)
    f = sb.scan_bittensor(f"send to {addr} please")
    assert kinds(f, "ss58_address") == ["sensitive"]
    broken = addr[:-1] + ("A" if addr[-1] != "A" else "B")
    assert not sb.ss58_valid(broken)
    assert not kinds(sb.scan_bittensor(broken), "ss58_address")
    print("  OK  SS58 address -> sensitive; bad checksum ignored")


def test_keyfiles_and_paths() -> None:
    hot = json.dumps({
        "accountId": "0x" + "ab" * 32,
        "secretPhrase": VECTOR_12,
        "secretSeed": "0x" + "cd" * 32,
        "privateKey": "0x" + "ef" * 64,
    })
    f = sb.scan_bittensor(hot)
    assert "secret" in kinds(f, "bittensor_keyfile")
    cold = "$NACL" + "x" * 40
    assert kinds(sb.scan_bittensor(cold), "encrypted_coldkey") == ["secret"]
    path = "cat ~/.bittensor/wallets/default/coldkey"
    assert "sensitive" in kinds(sb.scan_bittensor(path), "bittensor_wallet_path")
    print("  OK  hotkey JSON + encrypted coldkey -> secret; wallet path -> sensitive")


def test_integration_with_sas() -> None:
    """Through sas.cmd_out: mnemonic is BLOCKED, journal never holds the words."""
    sb.enable(sas)
    sb.enable(sas)  # idempotent
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        saved = (sas.JOURNAL, sas.HEAD, sas.PENDING, sas.QUARANTINE, sas.SALT, sas.KEY)
        sas.JOURNAL, sas.HEAD = root / "j.jsonl", root / "j.head"
        sas.PENDING, sas.QUARANTINE, sas.SALT, sas.KEY = root / "p.json", root / "q", root / "s", None
        try:
            secret_words = make_valid_mnemonic(24)
            p = root / "notes.txt"
            p.write_text("my wallet backup\n" + secret_words + "\n", encoding="utf-8")
            assert sas.cmd_out(p) == 2
            journal = sas.JOURNAL.read_text(encoding="utf-8")
            assert "bip39_mnemonic" in journal
            for w in set(secret_words.split()):
                assert f'"{w}"' not in journal and f" {w} " not in journal
            addr = sb.ss58_encode(rnd.token_bytes(32))
            q = root / "addr.txt"
            q.write_text(f"validator {addr}\n", encoding="utf-8")
            assert sas.cmd_out(q) == 3
            ok, msg = sas.verify_journal()
            assert ok, msg
        finally:
            (sas.JOURNAL, sas.HEAD, sas.PENDING, sas.QUARANTINE, sas.SALT, sas.KEY) = saved
    print("  OK  through sas.py: mnemonic BLOCKED, address PENDING, journal clean and valid")


def test_mistral_review_fixes() -> None:
    """Defects reported by the external review, 23/12."""
    # 2-byte SS58 prefix (49 chars) is now detected
    payload = bytes([0x40 | 0x01, 0x00]) + rnd.token_bytes(32)
    addr2 = sb.b58encode(payload + sb._ss58_hash(payload)[:2])
    assert len(addr2) in (49, 50) and sb.ss58_valid(addr2)
    assert kinds(sb.scan_bittensor(addr2), "ss58_address") == ["sensitive"]
    # first byte 0xC0 is not a valid SS58 prefix
    bad = bytes([0xC0, 0x00]) + rnd.token_bytes(32)
    assert not sb.ss58_valid(sb.b58encode(bad + sb._ss58_hash(bad)[:2]))
    # non-Bittensor paths are ignored
    for p in ("/home/user/hotkeys/backup.txt", "/tmp/coldkey-notes.txt", "/x/coldkey.bak"):
        assert not kinds(sb.scan_bittensor(p), "bittensor_wallet_path"), p
    assert kinds(sb.scan_bittensor("/w/coldkey"), "bittensor_wallet_path")
    assert kinds(sb.scan_bittensor("~/.bittensor/wallets/w/hotkeys/h1"), "bittensor_wallet_path")
    # 12 valid + 12 invalid: both reported
    f = sb.scan_bittensor(VECTOR_12 + " " + "abandon " * 12)
    assert kinds(f, "bip39_mnemonic") == ["secret"]
    assert kinds(f, "possible_mnemonic") == ["sensitive"]
    # a bare number no longer joins words; numbering "1." still does
    assert not sb.scan_bittensor(" 42 ".join(["abandon"] * 12))
    assert kinds(sb.scan_bittensor(" ".join(f"{i}. abandon" for i in range(1, 13))), "possible_mnemonic")
    print("  OK  review fixes: SS58 2-byte, prefix mask, paths, leftover words, numbers")


def main() -> int:
    print("Running sas_bittensor tests…")
    test_wordlist_integrity()
    test_checksum()
    test_mnemonic_formats()
    test_mnemonic_value_not_returned()
    test_bad_checksum_is_sensitive_not_secret()
    test_prose_no_false_positive()
    test_ss58()
    test_keyfiles_and_paths()
    test_integration_with_sas()
    test_mistral_review_fixes()
    print("All tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
