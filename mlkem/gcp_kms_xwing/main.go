// """
// the following sample will encapsulate using XWING using a local PEM key file
// and decapsulate using the gcp kms api

// assume key_version_name = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"
// is xwing key on gcp kms

// you can extract the publci PEM key via API or gcloud cli

// gcloud kms keys versions get-public-key 1     --key kem_key_3     --keyring kem_kr     --location global      --output-file /tmp/kem_xwing.bin     --public-key-format xwing-raw-bytes
// (printf '\x30\x82\x04\xd4\x30\x0d\x06\x0b\x2b\x06\x01\x04\x01\x83\xe6\x2d\x81\xc8\x7a\x03\x82\x04\xc1\x00'; cat /tmp/kem_xwing.bin)   | openssl base64 -A   | fold -w 64   | awk 'BEGIN{print "-----BEGIN PUBLIC KEY-----"} {print} END{print "-----END PUBLIC KEY-----"}' > v

// also see:

// python:
//   on Encapsulate/Decapsulate using GCP KMS XWING   https://gist.github.com/salrashid123/ac4fcf9acb7eed77d68c121bc5342728
// """

package main

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"

	"flag"
	"fmt"
	"os"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	//"github.com/cloudflare/circl/kem/xwing"
)

var (
	kmsURI            = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	publicKey         = flag.String("publicKey", "pub-ml-kem-768-xwing-public-gcpkms.pem", "Public Key")
	MLKEM768XWING_OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}
	MLKEM512_OID      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

	public = `-----BEGIN PUBLIC KEY-----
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
-----END PUBLIC KEY-----`
)

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// X-Wing specification constants (draft-connolly-cfrg-xwing-kem)
const (
	mlkemPubSize = mlkem.EncapsulationKeySize768 // 1184 bytes
	x25519Size   = 32
	xwingPubSize = mlkemPubSize + x25519Size // 1216 bytes
	xwingLabel   = `\./` + `/^\`             // 6-byte X-Wing sigil: 0x5c2e2f2f5e5c
)

// EncapsulateXWing takes a 1,216-byte X-Wing public key and returns a 1,120-byte
// ciphertext and a 32-byte shared secret.
func EncapsulateXWing(pk []byte) (ciphertext, sharedSecret []byte, err error) {
	if len(pk) != xwingPubSize {
		return nil, nil, errors.New("xwing: invalid public key length")
	}

	// 1. Parse ML-KEM-768 public key (first 1,184 bytes) and encapsulate
	pkM, err := mlkem.NewEncapsulationKey768(pk[:mlkemPubSize])
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM := pkM.Encapsulate()

	// 2. Parse X25519 public key (last 32 bytes) and perform ephemeral ECDH
	pkXBytes := pk[mlkemPubSize:]
	pkX, err := ecdh.X25519().NewPublicKey(pkXBytes)
	if err != nil {
		return nil, nil, err
	}
	ekX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := ekX.ECDH(pkX)
	if err != nil {
		return nil, nil, err
	}
	ctX := ekX.PublicKey().Bytes()

	// 3. Combine secrets using SHA3-256:
	// ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkXBytes)
	h.Write([]byte(xwingLabel))
	sharedSecret = h.Sum(nil)

	// 4. Concatenate ciphertexts: ct = ct_M (1088 B) || ct_X (32 B) = 1120 B
	ciphertext = make([]byte, 0, len(ctM)+len(ctX))
	ciphertext = append(ciphertext, ctM...)
	ciphertext = append(ciphertext, ctX...)

	return ciphertext, sharedSecret, nil
}
func main() {
	flag.Parse()

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(pubPEMBytes))

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		panic(err)
	}
	defer kmsclient.Close()

	// get the public key via API
	var pukixAPI SubjectPublicKeyInfo
	pk, err := kmsclient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            *kmsURI,
		PublicKeyFormat: kmspb.PublicKey_XWING_RAW_BYTES})
	if err != nil {
		log.Fatalf("kms-hpke: error getting KMS Public Key %v", err)
	}
	var alg asn1.ObjectIdentifier
	switch pk.Algorithm {
	case kmspb.CryptoKeyVersion_KEM_XWING:
		alg = MLKEM768XWING_OID
	default:
		log.Fatalf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
	}

	pukixAPI = SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: alg,
		},
		PublicKey: asn1.BitString{
			Bytes:     pk.PublicKey.Data,
			BitLength: len(pk.PublicKey.Data) * 8,
		},
	}

	log.Printf("Public Key Hex from API %s\n", hex.EncodeToString(pukixAPI.PublicKey.Bytes))
	// or get it from the PEM
	var pukixFile SubjectPublicKeyInfo
	pubPEMblock, rest := pem.Decode(pubPEMBytes)
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukixFile); err != nil {
		fmt.Printf("error unmarshaling publicKey PEM to asn1: %v", err)
		return

	} else if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	derBytes, err := asn1.Marshal(pukixFile)
	if err != nil {
		log.Fatalf("failed to marshal: %v", err)
	}

	// Wrap the DER bytes in a PEM block with Type "PUBLIC KEY"
	block := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: derBytes,
	}
	log.Printf("Public Key Hex from File %s\n", hex.EncodeToString(pukixFile.PublicKey.Bytes))
	log.Printf("%s\n", pem.EncodeToMemory(block))

	//////////////////////////////////////////////////////////

	// xwing_pub_bytes := pukixFile.PublicKey.Bytes
	// pk_m_bytes := xwing_pub_bytes[:1184]
	// pk_x_bytes := xwing_pub_bytes[1184:]
	// pubKey := append(pk_m_bytes, pk_x_bytes...)
	// ct, ss, err := EncapsulateXWing(pubKey)

	ct, ss, err := EncapsulateXWing(pukixFile.PublicKey.Bytes)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Ciphertext  Shared Secret: %x\n", ss)

	// // import 	"filippo.io/mlkem768/xwing"
	// ct, ss, err = xwing.Encapsulate(pubKey)
	// if err != nil {
	// 	log.Fatalf("Encapsulation failed: %v", err)
	// }
	// fmt.Printf("Ciphertext  Shared Secret: %x\n", ss)

	resp, err := kmsclient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       *kmsURI,
		Ciphertext: ct,
	})
	if err != nil {
		panic(err)
	}

	fmt.Printf("Shared Secret derived %x\n", resp.SharedSecret)

}
