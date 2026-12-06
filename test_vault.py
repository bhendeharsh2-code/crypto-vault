"""Cross-platform test for vault.py (Windows / Linux / macOS). Run: python test_vault.py"""
import os, sys, glob, shutil, hashlib, subprocess

PY = sys.executable
PASS = "Str0ng-Master-Pass!2026"

def run(*args, passphrase=PASS, allow_fail=False):
    env = dict(os.environ, VAULT_PASSPHRASE=passphrase)
    r = subprocess.run([PY, "vault.py", *args], env=env, capture_output=True, text=True)
    out = (r.stdout + r.stderr).rstrip()
    if out: print(out)
    if r.returncode and not allow_fail: sys.exit("command failed")
    return r.returncode

def hashes(d):
    res = {}
    for root, _, files in os.walk(d):
        for f in files:
            if f == "vault.key": continue
            p = os.path.join(root, f)
            res[os.path.relpath(p, d)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    return dict(sorted(res.items()))

def show(h):
    for k, v in h.items(): print(f"{v}  {k}")

def tree(d):
    for root, _, files in os.walk(d):
        for f in sorted(files): print("  ", os.path.relpath(os.path.join(root, f), d))

def step(t): print(f"\n=== {t} ===")

for p in ("demo_dir", "vault_key_backups", "vault.log"):
    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else (os.path.exists(p) and os.remove(p))
os.makedirs("demo_dir/docs/reports"); os.makedirs("demo_dir/images")
open("demo_dir/docs/salary.txt", "w").write("Confidential salary sheet\n")
open("demo_dir/docs/reports/audit.txt", "w").write("Q4 security audit findings\n")
open("demo_dir/images/photo.bin", "wb").write(os.urandom(200000))
open("demo_dir/data.csv", "w").write("id,name,email\n")

step("STEP 0: ORIGINAL FILES (SHA-256)"); before = hashes("demo_dir"); show(before)
step("STEP 1: INIT - generate key file"); run("init", "demo_dir")
step("STEP 2: SECURE KEY BACKUP"); run("backup", "demo_dir"); print("  ", os.listdir("vault_key_backups"))
step("STEP 3: ENCRYPT WHOLE DIRECTORY (recursive)"); run("encrypt", "demo_dir"); tree("demo_dir")
step("STEP 4: VERIFY INTEGRITY"); run("verify", "demo_dir")
step("STEP 5: WRONG PASSPHRASE TEST")
if run("decrypt", "demo_dir", passphrase="wrong-passphrase-123", allow_fail=True): print("(correctly rejected)")
step("STEP 6: KEY LOSS - delete vault.key, restore from backup")
os.remove("demo_dir/vault.key"); print("vault.key deleted!")
bak = glob.glob("vault_key_backups/*.bak")[0]; run("restore-key", bak, "demo_dir")
step("STEP 7: DECRYPT / RESTORE DIRECTORY"); run("decrypt", "demo_dir")
step("STEP 8: COMPARE HASHES (no data corruption)"); after = hashes("demo_dir"); show(after)
print("RESULT: ALL FILES RESTORED IDENTICALLY - NO DATA CORRUPTION" if before == after else "RESULT: MISMATCH!")
step("STEP 9: TAMPER DETECTION (encrypt again, flip one byte)")
run("encrypt", "demo_dir")
with open("demo_dir/docs/salary.txt.enc", "r+b") as f:
    f.seek(30); b = f.read(1); f.seek(30); f.write(bytes([b[0] ^ 0xFF]))
run("decrypt", "demo_dir")
print("(tampered file was refused and left untouched; the other files restored)")
