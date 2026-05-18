import os
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ======================
# Convert public key ke hex
# ======================
def pub_to_hex(pub):
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    ).hex()

# ======================
# Derive session key (HKDF)
# ======================
def derive_key(shared_secret):
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data'
    )
    return hkdf.derive(shared_secret)

# ======================
# MAIN PROGRAM
# ======================
def main():
    print("=== GENERATE KEY ===")

    # Generate key pair Alice & Bob
    alice_priv = x25519.X25519PrivateKey.generate()
    bob_priv = x25519.X25519PrivateKey.generate()

    alice_pub = alice_priv.public_key()
    bob_pub = bob_priv.public_key()

    print(f"[Alice] Public Key: {pub_to_hex(alice_pub)}")
    print(f"[Bob] Public Key: {pub_to_hex(bob_pub)}")

    # ======================
    # SHARED SECRET
    # ======================
    alice_shared = alice_priv.exchange(bob_pub)
    bob_shared = bob_priv.exchange(alice_pub)

    print(f"[Shared Secret] Alice: {alice_shared.hex()}")
    print(f"[Shared Secret] Bob:   {bob_shared.hex()}")

    # ======================
    # SESSION KEY
    # ======================
    alice_key = derive_key(alice_shared)
    bob_key = derive_key(bob_shared)

    print(f"[Session Key] Alice: {alice_key.hex()}")
    print(f"[Session Key] Bob:   {bob_key.hex()}")

    # ======================
    # ENKRIPSI (Alice)
    # ======================
    pesan = input("\n[Alice] Masukkan pesan: ")
    data = pesan.encode()

    aesgcm = AESGCM(alice_key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(nonce, data, None)

    print(f"\n[Alice] Ciphertext:")
    print(f"nonce = {nonce.hex()}")
    print(f"ct    = {ciphertext.hex()}")

    # ======================
    # DEKRIPSI (Bob)
    # ======================
    aesgcm_bob = AESGCM(bob_key)

    try:
        plaintext = aesgcm_bob.decrypt(nonce, ciphertext, None)
        print(f"\n[Bob] Terdekripsi: {plaintext.decode()} ✓")
    except Exception:
        print("\n[Bob] Gagal dekripsi!")

    # ======================
    # SIMULASI SESSION BARU
    # ======================
    print("\n=== SESSION BARU ===")

    alice_priv2 = x25519.X25519PrivateKey.generate()
    bob_priv2 = x25519.X25519PrivateKey.generate()

    alice_shared2 = alice_priv2.exchange(bob_priv2.public_key())
    new_key = derive_key(alice_shared2)

    print(f"[Session baru] Key: {new_key.hex()}")

    # coba decrypt pakai key baru (harus gagal)
    aesgcm_new = AESGCM(new_key)
    try:
        aesgcm_new.decrypt(nonce, ciphertext, None)
        print("❌ Harusnya gagal tapi berhasil (ERROR)")
    except Exception:
        print("✓ Tidak bisa decrypt pesan lama (AMAN)")

# ======================
if __name__ == "__main__":
    main()