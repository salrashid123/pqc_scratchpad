### This is a workaround to 

from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, Suite
)
from cryptography.hazmat.primitives import serialization

### pip install python-kms-hpke

from python_kms_hpke.common import PEMUtility
from cryptography.exceptions import InvalidTag
import hashlib
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.hpke import MLKEM768X25519PublicKey, MLKEM768X25519PrivateKey

public_key_pem = "certs/pub-xwing.pem"
private_key_pem = "certs/priv-xwing.pem"


### sample with reads xwing public and private keys from PEM, then HPKE encrypts and decrypts them
#### no kms is involved here, this is a simple, raw implementation 


def derive_xwing_private_key(seed: bytes) -> MLKEM768X25519PrivateKey:
    if len(seed) != 32:
        raise ValueError("X-Wing seed must be exactly 32 bytes")

    expanded = hashlib.shake_256(seed).digest(96)

    mlkem_seed = expanded[:64]

    x25519_seed = expanded[64:96]

    mlkem_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_seed)
    x25519_priv = x25519.X25519PrivateKey.from_private_bytes(x25519_seed)

    return MLKEM768X25519PrivateKey(mlkem_priv, x25519_priv)


try:

    with open(public_key_pem, "rb") as f:
        pem_data = f.read()

    p = PEMUtility()
    alg, pub = p.get_public_key(pem_data)
    print(alg)

    mlkem_pem_bytes, x25519_pem_bytes = p.extract_xwing_pk(pub)
     
    mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(mlkem_pem_bytes)
    x25519_pub = x25519.X25519PublicKey.from_public_bytes(x25519_pem_bytes)

    public_key = MLKEM768X25519PublicKey(mlkem_pub, x25519_pub)

    app_info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"

    kem = KEM.MLKEM768_X25519
    kdf =  KDF.HKDF_SHA256
    aead = AEAD.AES_256_GCM

    suite = Suite(kem, kdf, aead)

    ciphertext = suite.encrypt(plaintext, public_key, info=app_info)

    print(f"Ciphertext: {ciphertext.hex()}")
    
    with open(private_key_pem, "rb") as f:
        pem_data = f.read()

    alg, xwing_seed = p.get_private_key(pem_data)

    xwing_priv = p.extract_xwing_prk(xwing_seed)

    suite = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
    plaintext = suite.decrypt(ciphertext, xwing_priv, info=app_info)

    print(f"Plaintext {plaintext.decode('utf-8')}")

except InvalidTag as exc:
    print('invalidTag Exception ')
    print(exc)
except (TypeError, ValueError) as exc:
    print('type error or value error')
    print(exc)
except Exception as e:
    print("exception")
    print(e)