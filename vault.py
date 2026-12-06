#!/usr/bin/env python3
"""
Cryptographic Encryption Vault  -  Task 7 (Workora Cyber Security Internship)

Encrypts / decrypts whole directories with AES-256-GCM.

Key management design (envelope encryption):
  master passphrase --scrypt--> KEK (key-encryption key)
  random 256-bit DEK (data key) is wrapped (AES-GCM) with the KEK and stored in vault.key
  every file is encrypted with the DEK using a fresh random 96-bit nonce
  the file's relative path is bound as AAD, so files cannot be swapped/renamed undetected

Usage:
  python vault.py init     <dir>                   create key file (vault.key)
  python vault.py encrypt  <dir>                   encrypt every file -> *.enc
  python vault.py decrypt  <dir>                   restore originals
  python vault.py backup   <dir> [backup_dir]      secure timestamped key backup
  python vault.py restore-key <backup_file> <dir>  recover key file from backup
  python vault.py verify   <dir>                   check all .enc files authenticate
Passphrase is read with getpass (or VAULT_PASSPHRASE env var for automated tests).
"""
import os, sys, json, stat, hashlib, getpass, shutil, logging, base64
from datetime import datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

MAGIC = b"VLT1"
KEYFILE = "vault.key"
EXT = ".enc"
SCRYPT = {"n": 2**15, "r": 8, "p": 1}
SKIP = {KEYFILE, "vault.log"}

logging.basicConfig(filename="vault.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
def log(msg):
    logging.info(msg); print(msg)

def get_pass(confirm=False):
    p = os.environ.get("VAULT_PASSPHRASE")
    if p is None:
        p = getpass.getpass("Master passphrase: ")
        if confirm and p != getpass.getpass("Confirm passphrase: "):
            sys.exit("Passphrases do not match.")
    if len(p) < 12:
        sys.exit("Passphrase must be at least 12 characters.")
    return p.encode()

def derive_kek(passphrase, salt, params):
    return Scrypt(salt=salt, length=32, **params).derive(passphrase)

def lock_down(path):
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 600

def init_vault(d):
    kf = os.path.join(d, KEYFILE)
    if os.path.exists(kf):
        sys.exit("vault.key already exists - refusing to overwrite.")
    pw = get_pass(confirm=True)
    salt, dek, nonce = os.urandom(16), AESGCM.generate_key(256), os.urandom(12)
    wrapped = AESGCM(derive_kek(pw, salt, SCRYPT)).encrypt(nonce, dek, b"vault-dek")
    meta = {"version": 1, "kdf": "scrypt", "kdf_params": SCRYPT,
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "wrapped_dek": base64.b64encode(wrapped).decode(),
            "created": datetime.now().isoformat(timespec="seconds")}
    with open(kf, "w") as f: json.dump(meta, f, indent=2)
    lock_down(kf)
    log(f"[INIT] key file created: {kf} (scrypt + AES-256-GCM wrapped data key)")

def load_dek(d, pw):
    kf = os.path.join(d, KEYFILE)
    if not os.path.exists(kf): sys.exit("No vault.key found. Run init first.")
    m = json.load(open(kf))
    try:
        kek = derive_kek(pw, base64.b64decode(m["salt"]), m["kdf_params"])
        return AESGCM(kek).decrypt(base64.b64decode(m["nonce"]),
                                   base64.b64decode(m["wrapped_dek"]), b"vault-dek")
    except InvalidTag:
        log("[AUTH-FAIL] wrong master passphrase or corrupted key file")
        sys.exit("Wrong passphrase or corrupted key file.")

def scan(d, suffix=None, exclude_suffix=None):
    for root, _, files in os.walk(d):
        for fn in sorted(files):
            if fn in SKIP: continue
            if suffix and not fn.endswith(suffix): continue
            if exclude_suffix and fn.endswith(exclude_suffix): continue
            yield os.path.join(root, fn)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def encrypt_dir(d):
    dek = load_dek(d, get_pass()); aes = AESGCM(dek); n = 0
    for path in scan(d, exclude_suffix=EXT):
        rel = os.path.relpath(path, d).encode()
        nonce = os.urandom(12)
        data = open(path, "rb").read()
        blob = MAGIC + nonce + aes.encrypt(nonce, data, rel)
        tmp = path + EXT + ".tmp"
        with open(tmp, "wb") as f: f.write(blob)
        os.replace(tmp, path + EXT)          # atomic write
        os.remove(path); n += 1
        log(f"[ENCRYPT] {os.path.relpath(path, d)}  sha256={hashlib.sha256(data).hexdigest()[:16]}...")
    log(f"[DONE] {n} file(s) encrypted")

def decrypt_dir(d):
    dek = load_dek(d, get_pass()); aes = AESGCM(dek); n = 0
    for path in scan(d, suffix=EXT):
        blob = open(path, "rb").read()
        orig = path[:-len(EXT)]
        rel = os.path.relpath(orig, d).encode()
        if blob[:4] != MAGIC:
            log(f"[SKIP] not a vault file: {path}"); continue
        try:
            data = aes.decrypt(blob[4:16], blob[16:], rel)
        except InvalidTag:
            log(f"[TAMPER] authentication failed, file left untouched: {os.path.relpath(path, d)}")
            continue
        with open(orig, "wb") as f: f.write(data)
        os.remove(path); n += 1
        log(f"[DECRYPT] {os.path.relpath(orig, d)}  sha256={hashlib.sha256(data).hexdigest()[:16]}...")
    log(f"[DONE] {n} file(s) decrypted")

def verify_dir(d):
    dek = load_dek(d, get_pass()); aes = AESGCM(dek); ok = bad = 0
    for path in scan(d, suffix=EXT):
        blob = open(path, "rb").read()
        rel = os.path.relpath(path[:-len(EXT)], d).encode()
        try: aes.decrypt(blob[4:16], blob[16:], rel); ok += 1
        except InvalidTag: bad += 1; log(f"[VERIFY-FAIL] {os.path.relpath(path, d)}")
    log(f"[VERIFY] {ok} ok, {bad} failed")

def backup_key(d, bdir=None):
    kf = os.path.join(d, KEYFILE)
    if not os.path.exists(kf): sys.exit("No vault.key to back up.")
    bdir = bdir or os.path.join(d, "..", "vault_key_backups")
    os.makedirs(bdir, exist_ok=True); os.chmod(bdir, 0o700)
    dest = os.path.join(bdir, f"vault.key.{datetime.now():%Y%m%d-%H%M%S}.bak")
    shutil.copy2(kf, dest); lock_down(dest)
    with open(dest + ".sha256", "w") as f: f.write(sha256(dest) + "\n")
    log(f"[BACKUP] {os.path.abspath(dest)} (mode 600) + checksum file")

def restore_key(bak, d):
    chk = open(bak + ".sha256").read().strip()
    if sha256(bak) != chk: sys.exit("Backup checksum mismatch - backup corrupted!")
    dest = os.path.join(d, KEYFILE)
    shutil.copy2(bak, dest); lock_down(dest)
    log(f"[RESTORE-KEY] key file restored from {os.path.basename(bak)} (checksum OK)")

def main():
    a = sys.argv[1:]
    if len(a) < 2: print(__doc__); sys.exit(1)
    cmd = a[0]
    if cmd == "restore-key": return restore_key(a[1], a[2])
    d = a[1]
    if not os.path.isdir(d): sys.exit(f"Not a directory: {d}")
    {"init": init_vault, "encrypt": encrypt_dir, "decrypt": decrypt_dir,
     "verify": verify_dir, "backup": lambda x: backup_key(x, a[2] if len(a) > 2 else None)}[cmd](d)

if __name__ == "__main__":
    main()
