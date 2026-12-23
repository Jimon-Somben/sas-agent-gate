> NON VALIDÉ PAR LE PROPRIÉTAIRE. Vérification par Claude Code, 23/12/2026.

# SAS v3 : résultats de vérification

## Origine
- `sas.py` et `test_sas.py` : v2 + diffs de l'agent externe (points A et B). Les empreintes annoncées correspondent.
- `sas_bittensor.py` et `test_sas_bittensor.py` : 5 défauts signalés par la relecture externe, corrigés par Claude Code.

## Empreintes (sha256)
- sas.py b0d45c5b247d5c905be82e9d2bfee6afc572d19072e6cc4b0f168d4249791a28
- test_sas.py 8a5ea1f55431b944b2159fa4b93338e2e740c563b65411482d2906a16c525b7f
- sas_bittensor.py 9bcccf93cd74dc4de5b7c0ed7ffc6c4feed9cfd225a3ceeaeb8447379788e2bf
- test_sas_bittensor.py 192ffeb3d382b167fcb79514a032f3e11f081e6e4d72793218e70dadef095f82
- bip39_english.txt 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda

## Résultats
- test_sas.py : 18/18 OK.
- test_sas_bittensor.py : 10/10 OK. Le nouveau test échoue sur l'ancienne version du module (contrôle par mutation).
- Point A corrigé : en ligne de commande, une mauvaise phrase de passe fait refuser out, in, approve, deny et verify, sans aucune écriture.
- Point B corrigé : un journal réécrit sans signature affiche « NOT signed » ; `--require-mac` et l'ancre papier le refusent.
- Faux positifs Bittensor sur ~60 notes réelles : 0.

## Reste ouvert
- Cas limite, déjà présent dans la v2 d'après le code : si on utilise le SAS sans signature, puis qu'on lance `init`, les anciennes lignes non signées font échouer `verify`. Contournement : lancer `init` avant toute utilisation. Il ne bloque pas le checkpoint.
- Champ `privateKey` et en-tête `$NACL` : à confirmer sur une installation de test de bittensor-wallet.
- README : la licence reste à choisir.
