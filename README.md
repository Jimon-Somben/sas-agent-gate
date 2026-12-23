# SAS — Secure Access System + journal chaîné

Prototype checkpoint 2 — 2026 Bittensor Global Hackathon (HackQuest).

**« Le SAS décide, le journal garde la trace »**

Tout texte ou fichier qui entre ou sort passe par le SAS. Chaque décision est une ligne JSON dont le champ `prev` est le SHA-256 de la ligne précédente. Rien ne sort sans un `approve` humain. Un secret est `BLOCKED` et ne peut pas être approuvé.

## Règles

- Refus par défaut : une sortie sans secret est `PENDING`, jamais `APPROVED` toute seule.
- Local uniquement : bibliothèque standard Python, pas d'API, pas de cloud.
- Aucun secret réel dans le code ni dans la démo.
- La démo écrit seulement dans `demo_run/`. Elle ne touche pas au journal réel.

## Lancer

```bash
python3 sas.py demo
# ou
./demo.sh

python3 test_sas.py
```

## Commandes

| Commande | Effet |
|---|---|
| `python3 sas.py out PATH` | Sortie : secret → BLOCKED, sinon PENDING |
| `python3 sas.py in PATH` | Entrée : script / injection / binaire → BLOCKED, sinon quarantaine PENDING |
| `python3 sas.py approve ID` | Approuve seulement si le journal dit PENDING et si l'empreinte du fichier n'a pas changé |
| `python3 sas.py deny ID` | Refuse un PENDING présent dans le journal |
| `python3 sas.py init` | Crée le sel. La passphrase est saisie deux fois, masquée, et n'est pas stockée |
| `python3 sas.py verify` | Recalcule la chaîne, vérifie le HMAC des lignes et de `sas_journal.head` |
| `python3 sas.py verify --head HEX` | Compare à une empreinte gardée **hors de la machine** |
| `python3 sas.py status` | Liste les éléments en attente |
| `python3 sas.py demo` | Démonstration isolée dans `demo_run/` |

## Détection

Sortie, `BLOCKED` : jetons (`ghp_`, `github_pat_`, `sk-`, `sk-proj-`, `sk-ant-`, `AKIA`, Slack, Google), JWT, affectations `password=` / `api_key=`, clés privées PEM, cartes (Luhn).

Sortie, `PENDING` : e-mails, toutes les IPv4 (y compris privées), noms sensibles (`.env`, `credentials`…), et tout le reste.

Entrée, `BLOCKED` : extensions de scripts, magic bytes ELF (`\x7fELF`) et PE (`MZ`), injections EN/FR, caractères invisibles (zero-width, bidi U+202A–U+202E / U+2066–U+2069, tags U+E0000–U+E007F).

Le journal n'enregistre jamais la valeur d'un secret : type et position seulement.

## Le risque « quelqu'un contrôle le disque »

La chaîne détecte une ligne modifiée, insérée ou supprimée **au milieu**, et un journal vidé alors que `sas_journal.head` existe encore.

Elle ne détecte **pas** un attaquant qui réécrit le journal **et** le fichier `sas_journal.head` ensemble. Les deux fichiers sont sur le même disque.

Gestion retenue pour le prototype :

1. Après chaque écriture, `sas_journal.head` contient `{head, count}` — `head` est le SHA-256 de la dernière ligne.
2. Copier cette valeur **ailleurs** : papier, clé USB, autre machine, message au propriétaire. `verify` l'affiche en clair (`head=…`).
3. Plus tard : `python3 sas.py verify --head <valeur copiée>`. Si l'attaquant a tout réécrit, cette comparaison échoue.
4. Sans copie hors machine, le journal est une chaîne d'intégrité locale, pas une preuve contre le propriétaire du disque.

`python3 sas.py init` ajoute un HMAC (bibliothèque standard). La passphrase est lue uniquement par une saisie masquée (`getpass`), jamais par une variable d'environnement ni par la ligne de commande. Elle est transformée avec `scrypt` et un sel dans `sas_journal.salt`. Le sel peut rester sur le disque. La passphrase et la clé dérivée, non. Chaque ligne et le fichier de tête portent un MAC : couper la fin du journal et réécrire la tête sans la passphrase échoue à `verify`. La démo signe seulement son journal jetable, avec une passphrase visiblement fausse.

Hors périmètre de ce checkpoint : horodatage externe et ancrage Bittensor (décision du propriétaire). La clé physique, plus tard, remplace la saisie de la passphrase. Elle ne change pas ce modèle.

## Limites

- Pas de n8n, voix, filtrage réseau, ni OCR.
- Pas un antivirus : magic bytes ELF/PE seulement, pas d'analyse de contenu binaire.
- Fichiers non texte en sortie : lus en remplaçant les octets illisibles, puis `PENDING` (pas de sortie automatique).

## Licence
Copyright (C) 2026 les auteurs du SAS.

Ce programme est un logiciel libre, distribué sous la **GNU Affero General Public License v3** (AGPL-3.0-only). Voir le fichier `LICENSE`.
Toute version modifiée, y compris proposée comme service en ligne, doit rester ouverte sous la même licence.
