import os
import argparse
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(password.encode())

def encrypt_file(input_file, output_file, password):
    try:
        with open(input_file, "rb") as f:
            plaintext = f.read()

        salt = os.urandom(16)
        nonce = os.urandom(12)

        key = derive_key(password, salt)

        aesgcm = AESGCM(key)

        aad = os.path.basename(input_file).encode()

        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

        tag_length = 16

        with open(output_file, "wb") as f:
            f.write(salt)
            f.write(nonce)
            f.write(tag_length.to_bytes(4, 'big'))
            f.write(ciphertext)

        print("✅ Enkripsi berhasil!")

    except FileNotFoundError:
        print("❌ File input tidak ditemukan!")
    except Exception as e:
        print("❌ Error saat enkripsi:", str(e))

def decrypt_file(input_file, output_file, password):
    try:
        with open(input_file, "rb") as f:
            data = f.read()

        salt = data[:16]
        nonce = data[16:28]
        tag_length = int.from_bytes(data[28:32], 'big')
        ciphertext = data[32:]

        key = derive_key(password, salt)

        aesgcm = AESGCM(key)

        aad = os.path.basename(output_file).encode()
        
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)

        with open(output_file, "wb") as f:
            f.write(plaintext)

        print("✅ Dekripsi berhasil!")

    except FileNotFoundError:
        print("❌ File tidak ditemukan!")
    except InvalidTag:
        print("❌ Password salah atau file telah dimodifikasi!")
    except Exception as e:
        print("❌ Error:", str(e))


def main():
    parser = argparse.ArgumentParser(
        description="Aplikasi Enkripsi File AES-256-GCM"
    )

    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input_file")
    parser.add_argument("output_file")
    parser.add_argument("--password", required=True)

    args = parser.parse_args()

    if args.mode == "encrypt":
        encrypt_file(args.input_file, args.output_file, args.password)
    else:
        decrypt_file(args.input_file, args.output_file, args.password)


if __name__ == "__main__":
    main()