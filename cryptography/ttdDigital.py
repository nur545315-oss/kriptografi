import argparse
import json
import os
import base64
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    NoEncryption,
    Encoding,
    PrivateFormat,
    PublicFormat
)
from cryptography.exceptions import InvalidSignature
from getpass import getpass

# =========================
# HELPER
# =========================

def sha256_file(filepath):
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


# =========================
# KEY GENERATION
# =========================

def generate_keys(name):
    password = input("Masukkan password private key: ").encode()

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    # Save private key
    priv_bytes = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=BestAvailableEncryption(password)
    )

    with open(f"{name}.priv", "wb") as f:
        f.write(priv_bytes)

    # Save public key
    pub_bytes = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo
    )

    with open(f"{name}.pub", "wb") as f:
        f.write(pub_bytes)

    print("════════════════════════════")
    print("Key berhasil dibuat")
    print(f"Private Key : {name}.priv")
    print(f"Public Key  : {name}.pub")
    print("════════════════════════════")


# =========================
# LOAD PRIVATE KEY
# =========================

def load_private_key(filepath):
    password = input("Masukkan password private key: ").encode()

    with open(filepath, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=password
        )

# =========================
# LOAD PUBLIC KEY
# =========================

def load_public_key(filepath):
    with open(filepath, "rb") as f:
        return serialization.load_pem_public_key(
            f.read()
        )


# =========================
# SIGN FILE
# =========================

def sign_file(key_path, file_path):
    private_key = load_private_key(key_path)

    with open(file_path, "rb") as f:
        data = f.read()

    file_hash = hashlib.sha256(data).hexdigest()

    signature = private_key.sign(data)

    sig_path = file_path + ".sig"

    with open(sig_path, "wb") as f:
        f.write(base64.b64encode(signature))

    print("════════════════════════════")
    print("File berhasil ditandatangani")
    print(f"File      : {file_path}")
    print(f"Hash      : {file_hash}")
    print(f"Signature : {sig_path}")
    print("════════════════════════════")


# =========================
# VERIFY FILE
# =========================

def verify_file(key_path, file_path, sig_path):
    public_key = load_public_key(key_path)

    with open(file_path, "rb") as f:
        data = f.read()

    with open(sig_path, "rb") as f:
        signature = base64.b64decode(f.read())

    file_hash = hashlib.sha256(data).hexdigest()

    try:
        public_key.verify(signature, data)

        print("═══════════════════════════════════════════════")
        print("Hasil Verifikasi Tanda Tangan Digital")
        print("═══════════════════════════════════════════════")
        print(f"File      : {file_path}")
        print("Algoritma : Ed25519")
        print(f"Hash      : {file_hash}")
        print("Status    : ✓ VALID")
        print("Pesan     : Dokumen asli. Tanda tangan sah.")
        print("═══════════════════════════════════════════════")

    except InvalidSignature:

        print("═══════════════════════════════════════════════")
        print("Hasil Verifikasi Tanda Tangan Digital")
        print("═══════════════════════════════════════════════")
        print(f"File      : {file_path}")
        print("Algoritma : Ed25519")
        print(f"Hash      : {file_hash}")
        print("Status    : ✗ TIDAK VALID")
        print("Pesan     : Signature tidak cocok.")
        print("═══════════════════════════════════════════════")


# =========================
# MANIFEST
# =========================

def manifest_folder(key_path, folder_path):
    private_key = load_private_key(key_path)

    manifest = []

    for root, dirs, files in os.walk(folder_path):

        for filename in files:

            filepath = os.path.join(root, filename)

            if filepath.endswith(".sig"):
                continue

            with open(filepath, "rb") as f:
                data = f.read()

            file_hash = hashlib.sha256(data).hexdigest()

            signature = private_key.sign(data)

            signature_b64 = base64.b64encode(signature).decode()

            manifest.append({
                "file": filepath,
                "hash": file_hash,
                "signature": signature_b64
            })

    with open("manifest.json", "w") as f:
        json.dump(manifest, f, indent=4)

    print("════════════════════════════")
    print("Manifest berhasil dibuat")
    print("Output : manifest.json")
    print("════════════════════════════")


# =========================
# CLI
# =========================

parser = argparse.ArgumentParser(
    description="Digital Document Signature - Ed25519"
)

subparsers = parser.add_subparsers(dest="command")

# keygen
keygen_parser = subparsers.add_parser("keygen")
keygen_parser.add_argument("--name", required=True)

# sign
sign_parser = subparsers.add_parser("sign")
sign_parser.add_argument("--key", required=True)
sign_parser.add_argument("--file", required=True)

# verify
verify_parser = subparsers.add_parser("verify")
verify_parser.add_argument("--key", required=True)
verify_parser.add_argument("--file", required=True)
verify_parser.add_argument("--sig", required=True)

# manifest
manifest_parser = subparsers.add_parser("manifest")
manifest_parser.add_argument("--key", required=True)
manifest_parser.add_argument("--folder", required=True)

args = parser.parse_args()

if args.command == "keygen":
    generate_keys(args.name)

elif args.command == "sign":
    sign_file(args.key, args.file)

elif args.command == "verify":
    verify_file(args.key, args.file, args.sig)

elif args.command == "manifest":
    manifest_folder(args.key, args.folder)

else:
    parser.print_help()