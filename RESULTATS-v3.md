# SAS Agent Gate v3 — verification results (23 Dec 2026)

## Origin
- `sas.py`, `test_sas.py`: v2 plus fixes from an independent reviewing agent (wrong passphrase writes nothing; unsigned journal flagged, `--require-mac`). Announced SHA-256 values matched after applying the diffs.
- `sas_bittensor.py`, `test_sas_bittensor.py`: five defects reported by the same review, fixed.

## Results
- `test_sas.py`: 18/18 OK.
- `test_sas_bittensor.py`: 10/10 OK. The new test fails on the previous version of the module (mutation check).
- Command line, wrong passphrase: `out`, `in`, `approve`, `deny`, `verify` all refused, nothing written.
- Journal rewritten without signature: `verify` prints "NOT signed"; `--require-mac` and the offline anchor both fail it.
- Bittensor false positives on about 60 real working notes: 0.

## SHA-256
- sas.py `b0d45c5b247d5c905be82e9d2bfee6afc572d19072e6cc4b0f168d4249791a28`
- test_sas.py `8a5ea1f55431b944b2159fa4b93338e2e740c563b65411482d2906a16c525b7f`
- sas_bittensor.py `9bcccf93cd74dc4de5b7c0ed7ffc6c4feed9cfd225a3ceeaeb8447379788e2bf`
- test_sas_bittensor.py `192ffeb3d382b167fcb79514a032f3e11f081e6e4d72793218e70dadef095f82`
- bip39_english.txt `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`

## Still open
- Edge case: unsigned use followed by `init` makes `verify` fail. Workaround: run `init` first.
- `privateKey` field and `$NACL` header: to be confirmed on a real bittensor-wallet install.
