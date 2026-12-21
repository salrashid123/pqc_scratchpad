
### the following sample will encapsulate using XWING using a local PEM key file
###
## and decapsulate using the gcp kms api
## assume key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"
### is xwing key on gcp kms

### you can extract the publci PEM key via API or gcloud cli
## gcloud kms keys versions get-public-key 1     --key kem_key_3     --keyring kem_kr     --location global      --output-file /tmp/kem_xwing.bin     --public-key-format xwing-raw-bytes
## (printf '\x30\x82\x04\xd4\x30\x0d\x06\x0b\x2b\x06\x01\x04\x01\x83\xe6\x2d\x81\xc8\x7a\x03\x82\x04\xc1\x00'; cat /tmp/kem_xwing.bin)   | openssl base64 -A   | fold -w 64   | awk 'BEGIN{print "-----BEGIN PUBLIC KEY-----"} {print} END{print "-----END PUBLIC KEY-----"}' > v


from google.cloud import kms
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidTag
import pem
import asn1tools
import base64
from typing import Tuple


from cryptography.hazmat.primitives.asymmetric import x25519

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

XWING_LABEL = b"\\./" + b"/^\\"  # 0x5c2e2f2f5e5c

public_pem = """
-----BEGIN PUBLIC KEY-----
MIIE1DANBgsrBgEEAYPmLYHIegOCBMEAUQcNK3JI/ItgSbwkGOoUBqslVpBbxXG7
FcRHCHZWOyU/RbF8rGkE5xNzRAw8EpZ2B9G/2iQtKyA+tmKgS9tEDcIJF2mRJ1ah
f7iKJOLHjgJWygTH/rlTplaNqWuiW2sPegEeWuh3RMhlVARxpVAUCae69SJtQ2t8
+cEMPfA/E3sv79Igo2ljLju24+VGmzICiebGxipfjlVuvBsUDwhpfft2wjs3ztPH
j2hdafI+Y/gaXXx1xlOaOeZYhIHJw/xFvkgMGdWbLVVoGZcX6AVuVtQ4KomLzpWD
1EfIHMIdqixCzBISNjp9V7K87rlMrutKCNSim+Zd6veaUnmmo1mckmU1OggYZuVO
dVuZ77yZufbFfKujSFiPXgmS+nGNnPl4SUaEeoZAVrQy2NlYIpS+QqWrOslDfFYZ
VwJ6MUcZvgfL/xUFu8J8EuIN/TCpoPKKHEq2XTe8oHXGNweB2GOrkgAThEczaQk9
bgzJMWdtPJlJLRGCEAiknBbLCQRP1bB4mYMGwytLd8a+uhQf8sSIP7a5/ReAhhpS
BMxY20szTvIU8Yk5hbBP32wviQo09IykY8yLFNg/H8BdNoSlWxzO8rVun8soY9i8
AOdstushIYgv1Uim4zzKxYWs/FemlMAviLdaVQCtw+ScogANe4jJQbWuMwKEBoqS
a/ILeQFgTHQZ5/IYeOmbqFpd0VJf+/CXFnEs6uQsLhIhyAxl5JnG4VHLc9MyUHea
pUC0x1M4ssJd1pgg6SZfvtVKgTRjXUpmZbk+oFPIw/s/kJnMUeFopDjJS2lmJNaU
kzXNv+VSwxirZtWJ3ZRniNZksoAU8DEnmApWjyANXdh4EpoFNNAb54qNoohXykcI
s+gn/Ttn9waU/xBlmqs0qVYMIVF7TLow5ityInGfGXVVzOPAN7ZxOQijH/ub/tlE
d6N5N1YTxcop8fpfBUtdrVE3KTl+esd+iuFGXPtwE8CLYmlJ4UK0qQHCVPeu/uUt
R8gjJDAQ08ZeHguGcLi1yTaiaRCiovO7QCutNCa9TDEIAilVP2wmE4uhl5JYDzN3
QyQvPzhDdvWyjMQ42ZRPO3JQyqlmcQoJBOhswzRzYQwnLkeavvm62pLLUgcHNwbN
L9WHh7VRKPlQvHbFppMOklIuOOOHXAdmRiHHAAJQm/Y4TdGGSiE4YMg7TbyHu1NP
x9xLLGEsf5fLK4pwMWDNNzYi52g7slaRCshfYJiAWZxdzJy1HTRAM1OQPNTAK/Mf
JrdWd4NVkcUR17UK/vW2zqi1KSQg5sh+IYdXkukr3LCz6ygqIAaW5ASQrEAksQRH
yLkCFQFWt2wNH1GKLCQ0MMQvKhsDUFAuPmEvlok1+QpTwlpWFDjFRyomAeRyOBMz
UVxN3+mwrXuEcWaTktFPwOAtNre8N1LBW+sY/nVnPWouUZxfUCmdH9aBoNh4q1p1
DZZhiuzPMqO1rXUsG4qs/MqOd0UEtSqhINiwQkgbaZTIX5TGLRWebOuIq7KkfLBz
uNUmStctDEMPE8dfnIsGHGekfKm5g6OEwgRjsfxo7xEFGicjVb0qVpjI3RfdTJr9
1RMqnzpe5qauXQ9zHaTyM+VZlnpqHhK0fhyNFhszWJJrvE76ALvqTA==
-----END PUBLIC KEY-----
"""
MLKEM_512_OID = "2.16.840.1.101.3.4.4.1"
MLKEM_768_OID = "2.16.840.1.101.3.4.4.2"
MLKEM_1024_OID = "2.16.840.1.101.3.4.4.3"
XWING_768_OID = "1.3.6.1.4.1.62253.25722"

_private_asn_spec = """
    PKCS8-PRIVATE-KEY-INFO DEFINITIONS ::= BEGIN
        PrivateKeyInfo ::= SEQUENCE {
        version                   Version,
        privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
        privateKey                PrivateKey,
        attributes           [0]  IMPLICIT Attributes OPTIONAL 
        }
        
        Version ::= INTEGER { v1(0) }

        AlgorithmIdentifier ::=  SEQUENCE  {
            algorithm            OBJECT IDENTIFIER,
            parameter            ANY DEFINED BY algorithm OPTIONAL 
        }      
        Attribute ::= SEQUENCE {
            attrType          OBJECT IDENTIFIER,
            attrValues        SET OF ANY
        }

        PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier

        PrivateKey ::= OCTET STRING

        Attributes ::= SET OF Attribute

    END
    """

_public_asn_spec = """
    PKCS8-PUBLIC-KEY-INFO DEFINITIONS ::= BEGIN
        SubjectPublicKeyInfo ::= SEQUENCE {
            algorithm AlgorithmIdentifier,
            subjectPublicKey BIT STRING
        }
        
        AlgorithmIdentifier ::=  SEQUENCE  {
            algorithm            OBJECT IDENTIFIER,
            parameter            ANY DEFINED BY algorithm OPTIONAL 
        }      
    END
    """

def get_public_key( pem_string) -> Tuple[str,bytes]:
        _pkcs8_public_spec = asn1tools.compile_string(_public_asn_spec)
        _pkcs8_private_spec = asn1tools.compile_string(_private_asn_spec)
        try:
            pem_object = pem.parse(pem_string)
            encoded_bytes = pem_object[0].bytes_payload
            f = base64.b64decode(encoded_bytes) 
            decoded_key = _pkcs8_public_spec.decode('SubjectPublicKeyInfo', f)
            alg = decoded_key['algorithm']['algorithm']               
        except Exception as e:
            print(f"Error decoding ASN.1 public key: {e}")
            raise e
        if alg == MLKEM_512_OID:
            raise Exception("MLKEM 512 not supported")
        elif alg == MLKEM_768_OID:
            pass
        elif alg == MLKEM_1024_OID:
            pass       
        elif alg == XWING_768_OID:
            pass            
        else:
            raise Exception("unknown algorithm {}",alg)
        return alg, bytes(decoded_key['subjectPublicKey'][0])
        
## from ai
def xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA3_256())
    digest.update(ss_m)
    digest.update(ss_x)
    digest.update(ct_x)
    digest.update(pk_x)
    digest.update(XWING_LABEL)
    return digest.finalize()

def xwing_encapsulate(pk_xwing: bytes) -> tuple[bytes, bytes]:
    if len(pk_xwing) != 1216:
        raise ValueError("X-Wing public key must be 1216 bytes")

    # Split 1184-byte ML-KEM-768 key and 32-byte X25519 key
    pk_m_bytes = pk_xwing[:1184]
    pk_x_bytes = pk_xwing[1184:]

    # 1. ML-KEM-768 Encapsulation
    pk_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m_bytes)
    ss_m, ct_m = pk_m.encapsulate()

    # 2. Ephemeral X25519 Key Exchange
    pk_x = x25519.X25519PublicKey.from_public_bytes(pk_x_bytes)
    ek_x = x25519.X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )
    ss_x = ek_x.exchange(pk_x)

    # 3. Combine into 32-byte shared secret and 1120-byte ciphertext
    shared_secret = xwing_combiner(ss_m, ss_x, ct_x, pk_x_bytes)
    ciphertext = ct_m + ct_x
    return ciphertext, shared_secret

kms_client = kms.KeyManagementServiceClient()
key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"

try:
    info = b"app-context-v1"
    plaintext = b"Post-quantum secret payload"


    s, k = get_public_key(pem_string=public_pem)
    print('public key from file')
    print(s)

    # request = kms.GetPublicKeyRequest(
    #             name=key_version_name,
    #             public_key_format=kms.PublicKey.PublicKeyFormat.XWING_RAW_BYTES,
    # )

    # pub_key_response = kms_client.get_public_key(request=request)
    # k = pub_key_response.public_key.data
    # print('public key from api')
    # print(k.hex())
    # print()

    ciphertext, shared_secret = xwing_encapsulate(k)
    print(shared_secret.hex())

    response = kms_client.decapsulate(
                request={
                    "name": key_version_name,
                    "ciphertext": ciphertext,
                }
    )
    print(response.shared_secret.hex())    

except InvalidTag as exc:
    print('invalidTag Exception ')
    print(exc)
except (TypeError, ValueError) as exc:
    print('type error or value error')
    print(exc)
except Exception as e:
    print("exception")
    print(e)
