import os
import json
import hashlib
import argparse
import hmac

BASELINE_FILE = "baseline.json"

# ======================
# HASH FILE (SHA-256)
# ======================
def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(4096):
            h.update(chunk)
    return h.hexdigest()

# ======================
# SCAN FOLDER
# ======================
def scan_folder(folder):
    result = {}
    for root, dirs, files in os.walk(folder):
        for file in files:
            full_path = os.path.join(root, file)
            result[full_path] = hash_file(full_path)
    return result

# ======================
# HMAC BASELINE
# ======================
def generate_hmac(data, password):
    key = password.encode()
    msg = json.dumps(data, sort_keys=True).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()

# ======================
# INIT (BUAT BASELINE)
# ======================
def init(folder, password):
    data = scan_folder(folder)
    print(f"[INIT] Memindai {len(data)} file...")

    mac = generate_hmac(data, password)

    output = {
        "data": data,
        "hmac": mac
    }

    with open(BASELINE_FILE, "w") as f:
        json.dump(output, f, indent=4)

    print(f"[INIT] Baseline disimpan: {BASELINE_FILE} (HMAC dilindungi)")

# ======================
# CHECK (VERIFIKASI)
# ======================
def check(folder, password):
    if not os.path.exists(BASELINE_FILE):
        print("[ERROR] Baseline tidak ditemukan!")
        return

    with open(BASELINE_FILE, "r") as f:
        baseline = json.load(f)

    data_old = baseline["data"]
    hmac_old = baseline["hmac"]

    # cek HMAC dulu
    hmac_new = generate_hmac(data_old, password)

    if not hmac.compare_digest(hmac_old, hmac_new):
        print("[ERROR] Baseline dimodifikasi! HMAC tidak valid — baseline tidak dipercaya.")
        return

    # scan ulang
    data_now = scan_folder(folder)
    print(f"[CHECK] Memindai {len(data_now)} file...")

    unchanged = 0

    # cek file lama
    for path in data_old:
        if path not in data_now:
            print(f"[HAPUS] {path}")
        elif data_old[path] != data_now[path]:
            print(f"[UBAH] {path}")
            print(f"Baseline: {data_old[path]}")
            print(f"Sekarang: {data_now[path]}")
        else:
            unchanged += 1

    # cek file baru
    for path in data_now:
        if path not in data_old:
            print(f"[BARU] {path}")

    print(f"[OK] {unchanged} file tidak berubah")

# ======================
# CLI
# ======================
def main():
    parser = argparse.ArgumentParser(description="File Integrity Monitor (FIM)")
    parser.add_argument("mode", choices=["init", "check"])
    parser.add_argument("folder")
    parser.add_argument("--password", required=True)

    args = parser.parse_args()

    if args.mode == "init":
        init(args.folder, args.password)
    else:
        check(args.folder, args.password)

if __name__ == "__main__":
    main()