# Cryptographic Encryption Vault

Python tool that encrypts and decrypts whole directories (recursively) using **AES-256-GCM**, with a passphrase-protected key file and secure key backups.

## Features
- Recursively scans a directory and encrypts every file to `<name>.enc` (originals removed after a successful atomic write)
- AES-256-GCM authenticated encryption: a fresh random 96-bit nonce per file
- Master passphrase -> **scrypt** (N=2^15, r=8, p=1) -> key-encryption key
- Envelope encryption: a random 256-bit data key is wrapped by the passphrase-derived key and stored in `vault.key` (mode 600)
- Timestamped key backups (mode 600) with a SHA-256 checksum, plus `restore-key`
- File path is bound as AAD, so renamed or swapped files fail authentication
- Tampered files are refused and left untouched; wrong passphrase is rejected
- All actions logged to `vault.log`

## Requirements
    pip install cryptography

## Usage
    python vault.py init        <dir>
    python vault.py backup      <dir> [backup_dir]
    python vault.py encrypt     <dir>
    python vault.py verify      <dir>
    python vault.py decrypt     <dir>
    python vault.py restore-key <backup_file> <dir>

Passphrase (min 12 chars) is asked via a hidden prompt. For automated tests only, set `VAULT_PASSPHRASE`.

## Test
    python test_vault.py

`execution_log.txt` shows: encryption of a nested directory, integrity check, wrong-passphrase rejection, key loss + recovery from backup, full restoration with matching SHA-256 hashes (no corruption), and tamper detection.

## Key management best practices used
- Never store the passphrase; key file is useless without it
- Key file permissions restricted to owner
- Backup key file kept **outside** the encrypted directory (store it offline / on separate media)
- Integrity-checked backups and authenticated encryption throughout
