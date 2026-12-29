
### HPKE with TPM based ecc and mlkem keys

Start wolftpm with PQC support and apply the patch for go-tpm as described in

*  [Using TPM based MLKEM and MLDSA](https://github.com/salrashid123/pqc_scratchpad/blob/main/tpm/README.md)


These samples requires  `go 1.28+` because that supports easier parsing of ml keys.  For now, i'm using `go1.28rc1`

```bash
go 1.28

toolchain go1.28rc1
```

first startup swtpm

```bash
export TPM2TOOLS_TCTI="swtpm:port=2321"
tpm2_startup -c
```

### DHKEM

```bash
export TPM2TOOLS_TCTI="swtpm:port=2321"
tpm2_startup -c

go run keygen/main.go -keytype p256 --pubkey=certs/public.pem --privkey=certs/private.pem
go run decrypt/main.go -keytype p256 --pubkey=certs/public.pem --privkey=certs/private.pem

go run keygen/main.go -keytype p521 --pubkey=certs/public.pem --privkey=certs/private.pem
go run decrypt/main.go -keytype p521 --pubkey=certs/public.pem --privkey=certs/private.pem
```

### MLKEM

```bash
go run keygen/main.go -keytype ml768 --pubkey=certs/public.pem --privkey=certs/private.pem
go run decrypt/main.go -keytype ml768 --pubkey=certs/public.pem --privkey=certs/private.pem

go run keygen/main.go -keytype ml1024 --pubkey=certs/public.pem --privkey=certs/private.pem
go run decrypt/main.go -keytype ml1024 --pubkey=certs/public.pem --privkey=certs/private.pem
```

### Hybrid KEM

the sample in this repo only does `MLKEM-768+P256`

```bash
$ go run hybrid_keygen/main.go
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdUu+EvfHMDzIxRfPR/XynZoa0so1
3K1rUDmBeDNS60+wpr9qGARSq6T+zGTf2xS99ym4qmbCNnYbBeO8iG0bsQ==
-----END PUBLIC KEY-----

KEM Type: 2
-----BEGIN PUBLIC KEY-----
MIIEsjALBglghkgBZQMEBAIDggShAGUcHxV4C+gRblRbbgd1iYvAZGkbfnWkpBWm
PWtiJXoUVfYXUIxoCfCgtaWHh3WynQIkTwr3ScV8CO4Yd6ZYScLMorLGpc7lyqfV
NObpxsBQa/RDeaFbVFwzQ+JqaWqyBEDsaSqsqEWJImo2M3qFrNYQSabYuCZpDtvw
OelqHJcckh4FNFxoNTeYqkCUz4McqvhKRqezO74ZafKYM5LjLdBZeutKuJk8k2QQ
THk7U3v2vocyA5+pD0mlMw0qCh5oce3JpzSxi4yWROSXN+1LbFzbMX8LdkJsBhiw
dUAoocc0df8sahQ3GWT6fu8DLzXcumhijXNEY07BCXfWNC+Ym1ynNaOjbZMUPAsC
YNMKU+xoh/KbIOoKi+OzupJYY1p4ZsZHx/Nkpf96wN3LBLtMycO1fjDFe9cZGNHm
ONYoMLAhe3UYRH5oXvaoENVowOghCtOwCs8YexpUvhcod9ByuTJgxi3QuQUXIhuq
fkHGBOyypmdWcND1V+eoGqDzRbLIbZkxYIyqU2l3bcSXI2gcO5nYh/ElQqUqV0bb
WPTpu97YEFORmPfxvkAySIHzClPQruPreez1xSbljrUsYeyiWZXJqmnLfgg3O68H
JmIzSHTpFyJhBd5SEi4MhU5lEbEMbhKDdew3rAJqKgU1ilJAcNsqXzs3KCvQk/Ka
LUkpXAc0E2NJy1M5RfgkKGVbzvaDSOybVvS5fn+la1hMWS6UQpMHjZ/EEutmXwUG
RH8oYV8KNNbWrUJcERAyyJhZyNYxnClogNo1N3r7ZEVJH5Cyl+O1W6IKojzBs6X8
ysMMmuN4YcOje/kRWanBr8yRmEYmHNsVlPyBUkAxKqexVNdKONWGKwx1Ak21h/QA
P+jVwe+CPZ0nyuSBNon5fIBaV/T2TF+1cshxuHYQT/MxgE4BYvRZlb5LbRIjYdXr
fIGyScujeM5LpEPJfPIZnXtqSPiKyo43JIE8wZU5XsF7OtQUwwgjlQJ7zxz6Zj8X
dr3UCIJXmqTSew+SffYAjwXETAdlnEL5t4IaiIghCl3nILzLlTa5dVF6Wbu5E47W
M83wMwBZvpzAuZOiDm3rIpvzrgsGC81zvULLwzbhtlUHVqAalrGsw9BCQeZFJjIR
NN0IWZrAY83qBT+TgnOaTocGaa4stKSRMYjjziuBips4BSrhVj8RX45FgJ2piWk4
HP47AMLqpPa7AY95Mw+CQTLyP6dJMRUIFkusjOFLUgLZDiZTzKk7FB07CTDohYEm
YkqDMfizVjrkUrMUKAHYIkTWdhkwCGNbxXpmFHxWJ3dAl+thBjJRXz4LdzqDqIg8
c/tRtel3OPhnRqj2yk2HBaR1BBDLGoiQEw2GjVMpJts7OjRhv+tQDQaAZLoqJ1Hi
St1ZFWPSQq7XrZh8j8kcEAkoeTHqBk6oSNEAdbeWdup8EAzKczsKv4yTf8SGSCUV
w05QxI2wD4o5nmFSmYE7pfS7iPAcp1GCca3Dz2jbO9AsnRNpNwnxuC7AIEOIZwaM
RYocm550Xzf4kULmPNHULpmHNQu1fQ/4ggw6bSYDcziJFUPtSYwBQCmC45s+3IxO
3BDMlnUz
-----END PUBLIC KEY-----


$ go run hybrid_decrypt/main.go 
ciphertext: 826656d7cb5b85840cb6078dc778c3f11f8ce1c2bf3605db81a45529d26a9b26de692845e6f29517d6db88b83bbfdeb567f50432c0f099216444e7df41fc409498ef8c7b6f046fc0af795d2fab2bc3171cdcd828c9815138854fe0818c612d51ff66608af57424e66a2a50d3c17870db96e2944803f76dc62145a4417d3e9ad08f083e67d05021c7e3c4f7be0839b12b63a3d613910c560d8c02f0ef6b40029c64fa747601f258dbab17cc1280c981263281e3fc04d0b68a43d022662c7b27b839a0486589d1cc53e1afa15cf388bb5c36204b8c8fbf30a4b9e0c6b83e00ba93702e4ca2baf4b86396aa48c48e29aab5b8528fbd2c67ea1c5766996d7e0e0972bb7bfe7147de358f540edd1b4fadbd98c1ff739f630e76841f83f4c149960494d685403570d7eb0bbee270309d84339f798c937ac5c9924fa07fa4f0d5a44206e8b0429ceef364b7f943f054263621030a61b84946b8323b3a46ddcd066732c859223255479af0cd91d71ddc6bfffc2e773f96646eb9426a97e5caabbf8adb8792716360b3932547defd73bd6cfae7cac9abb905778b225ffe24763af88118dcb3ac47f6e43d30011855dbbf0c22dbea2348b82d245b4bd7824ce8e0ee582b39c85da8c2910bdd56f4c0eac4b083e9345a2bd8100c76266ea22d3fee0aa4724ddb7c9f72fc97509dfed9578aa5160e19333946ba625e730f1a6051f2bab0715edbca3a3bc9a97db011cb16dc72a8b754eb49dfdbc4f882b7776a3ad760e1f2a2da4751207ab0ba65431379cd093f51f966984a517389ed69c01fc2c188203db34cf374f4ed691d4bd3b1462cd7debfd7d56946714187ecc06ff6d0770345d278ef5cdae22db1fe91f4ff446720f1fb535602d327abb5974b75c2b7cf5b11a5a06fdd9d40cd8e1782c08cbec28f191469faba75805d08a871df1f8f464e9cc1a54a0ed5b06b26902d8352208170f50cd10663675fab3704b8fdb45134732ecd16e7eca3cee2ad1aebd94e77549e378853797dabad015d411988d5f87eee81a34219c89d56381e04e21b341029000eea5ef57c846e086dd9b16028cbb736f0896d850df94a4e0eeabe5d9038c4e1581cb55d1db48766d8cd19b0d8bf71ef6e87267c226ae449c9e89a3c19dc9bfff23e7d95057db318b855ee8c5508bfe5eca505edd21c2c0ecf1244c654c8956a4bd6e4ca4fe98dffd23310b5753bcf90d02514952641cc96895f998f0d2f9fea336f9aab5ab62ec84f33e0ffc9b95fe87c447d2fada5e528cabdd0a0ba4558f95e21b0514069ba837e4c737e3919cc531e095651394dc1c280c216a0bf5faf2514eb168844d168072fa9c37ecb96563d218d8e7e3ec6fde15cdf76fe19ee67ef0cd5b1df158b94ee884a9c3c89debc5da956e9bcb202b37bf2785a85695e8b94ba4075fe880736ca2024cfe34eb37f1dc7dcd6efa0ddc5205ba109de984046705ac677fd8c2fd52a44290addb7cd4b40ff8117cd5dafec02e6c895f918c05eb63119be13970f8cb828cc56dceab759a65febe20471bf5251b630d4884a85778f3396c31a2b505dab59f1d708774c5437c85a9fc2428e4fdfb110fc0a04e39437445122cfc254029e73790ebd2cc2926a70c2de4a5035119b38f1ee6b1aacb870a97bde2a9c8935ceb7caa6ee799f61bad6a8
plaintext: secret payload
PlainText as recipient: secret payload

```


```golang
package tpmhpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"log"

	"crypto/mlkem"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	// kmshpke "github.com/salrashid123/kms-hpke"
	"golang.org/x/crypto/curve25519"
)

// X-Wing label: \./^\ (0x5c2e2f5e5c) + 0x00
// var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x5e, 0x5c, 0x00}
// X-Wing specification constants (draft-connolly-cfrg-xwing-kem)
const (
	xwingLabel = `\./` + `/^\` // 6-byte X-Wing sigil: 0x5c2e2f2f5e5c

)

// function which directly opens a ciphertext
func Open(rwr transport.TPM, kemKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info, ciphertext []byte) ([]byte, error) {

	var encSize int
	switch kem.ID() {
	case hpke.DHKEM(ecdh.P256()).ID():
		cp, err := dhkemParamsForCurve(ecdh.P256())
		if err != nil {
			return nil, err
		}
		if cp.kemID != kem.ID() {
			return nil, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
		}
		encSize = int(cp.nEnc)
	case hpke.DHKEM(ecdh.P384()).ID():
		cp, err := dhkemParamsForCurve(ecdh.P384())
		if err != nil {
			return nil, err
		}
		if cp.kemID != kem.ID() {
			return nil, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
		}
		encSize = int(cp.nEnc)
	case hpke.DHKEM(ecdh.P521()).ID():
		cp, err := dhkemParamsForCurve(ecdh.P521())
		if err != nil {
			return nil, err
		}
		if cp.kemID != kem.ID() {
			return nil, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
		}
		encSize = int(cp.nEnc)
	case hpke.MLKEM768().ID():
		encSize = mlkem.CiphertextSize768
	case hpke.MLKEM1024().ID():
		encSize = mlkem.CiphertextSize1024
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(ciphertext) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected %d", encSize)
	}

	enc, ctPart := ciphertext[:encSize], ciphertext[encSize:]

	// 3. Recreate the primary parent key (using the standard H2 template)
	primaryKey, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(kemKey.Parent),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(keyfile.ECCSRK_H2_Template),
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: primaryKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()

	ecdhKey, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   tpm2.TPM2BName(primaryKey.Name),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic:  kemKey.Pubkey,
		InPrivate: kemKey.Privkey,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("Failed to load key into TPM: %v", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: ecdhKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()

	dcapRespdirect, err := tpm2.Decapsulate{
		KeyHandle: tpm2.NamedHandle{
			Handle: ecdhKey.ObjectHandle,
			Name:   ecdhKey.Name,
		},
		CipherText: tpm2.TPM2BKEMCipherText{
			Buffer: enc,
		},
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}

	ctxFromSS, err := KeyScheduleBase(kem, kdf, aead, dcapRespdirect.SharedSecret.Buffer, info)
	if err != nil {
		return nil, err
	}

	openedFromSS, err := ctxFromSS.Open(nil, ctPart)
	if err != nil {
		return nil, err
	}
	return openedFromSS, nil
}

// function which directly opens a ciphertext with a recipient context and AAD
func NewRecipient(enc []byte, rwr transport.TPM, kemKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*KeyContext, error) {
	var encSize int
	switch kem.ID() {
	case hpke.DHKEM(ecdh.P256()).ID():
		cp, err := dhkemParamsForCurve(ecdh.P256())
		if err != nil {
			return nil, err
		}
		if cp.kemID != kem.ID() {
			return nil, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
		}
		encSize = int(cp.nEnc)
	case hpke.DHKEM(ecdh.P384()).ID():
		cp, err := dhkemParamsForCurve(ecdh.P384())
		if err != nil {
			return nil, err
		}
		if cp.kemID != kem.ID() {
			return nil, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
		}
		encSize = int(cp.nEnc)
	case hpke.DHKEM(ecdh.P521()).ID():
		cp, err := dhkemParamsForCurve(ecdh.P521())
		if err != nil {
			return nil, err
		}
		if cp.kemID != kem.ID() {
			return nil, fmt.Errorf("KEMID mismatch, got %d, expected %d", cp.kemID, kem.ID())
		}
		encSize = int(cp.nEnc)
	case hpke.MLKEM768().ID():
		encSize = mlkem.CiphertextSize768
	case hpke.MLKEM1024().ID():
		encSize = mlkem.CiphertextSize1024
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(enc) != encSize {
		return nil, fmt.Errorf("enc too short, expected %d, got %d", encSize, len(enc))
	}

	primaryKey, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(kemKey.Parent),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(keyfile.ECCSRK_H2_Template),
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: primaryKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()

	ecdhKey, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   tpm2.TPM2BName(primaryKey.Name),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic:  kemKey.Pubkey,
		InPrivate: kemKey.Privkey,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("Failed to load key into TPM: %v", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: ecdhKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()

	dcapRespdirect, err := tpm2.Decapsulate{
		KeyHandle: tpm2.NamedHandle{
			Handle: ecdhKey.ObjectHandle,
			Name:   ecdhKey.Name,
		},
		CipherText: tpm2.TPM2BKEMCipherText{
			Buffer: enc,
		},
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}

	return KeyScheduleBase(kem, kdf, aead, dcapRespdirect.SharedSecret.Buffer, info)
}

const (
	mlkem768CiphertextSize = 1088
	p256PointSize          = 65                                     // Uncompressed SEC1 point (0x04 || X || Y)
	hybridEncSize          = mlkem768CiphertextSize + p256PointSize // 1153 bytes
	hybridLabel            = "MLKEM768-P256"
)

// function which directly opens a ciphertext
func OpenHybrid(rwr transport.TPM, mlKEMKey *keyfile.TPMKey, ecKEMKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info, ciphertext []byte) ([]byte, error) {

	var encSize int

	switch kem.ID() {
	case hpke.MLKEM768P256().ID():
		encSize = hybridEncSize //mlkem.CiphertextSize768 + ecdh.
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(ciphertext) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected %d", encSize)
	}

	ctM := ciphertext[:mlkem.CiphertextSize768]
	ctX := ciphertext[mlkem.CiphertextSize768 : mlkem.CiphertextSize768+p256PointSize]
	aeadPayload := ciphertext[mlkem.CiphertextSize768+p256PointSize:]

	primaryKey, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(mlKEMKey.Parent),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(keyfile.ECCSRK_H2_Template),
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: primaryKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()

	mlkemKey, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   tpm2.TPM2BName(primaryKey.Name),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic:  mlKEMKey.Pubkey,
		InPrivate: mlKEMKey.Privkey,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("Failed to load key into TPM: %v", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: mlkemKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()
	dcapRespdirect, err := tpm2.Decapsulate{
		KeyHandle: tpm2.NamedHandle{
			Handle: mlkemKey.ObjectHandle,
			Name:   mlkemKey.Name,
		},
		CipherText: tpm2.TPM2BKEMCipherText{
			Buffer: ctM,
		},
	}.Execute(rwr)
	if err != nil {
		return nil, err
	}

	ssM := dcapRespdirect.SharedSecret.Buffer
	flush := tpm2.FlushContext{FlushHandle: mlkemKey.ObjectHandle}
	_, _ = flush.Execute(rwr)
	/// now do the ecdh exchange

	ecdhKey, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   tpm2.TPM2BName(primaryKey.Name),
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic:  ecKEMKey.Pubkey,
		InPrivate: ecKEMKey.Privkey,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("Failed to load key into TPM: %v", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: ecdhKey.ObjectHandle}
		_, _ = flush.Execute(rwr)
	}()

	rp, err := tpm2.ReadPublic{
		ObjectHandle: ecdhKey.ObjectHandle,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create object TPM %v", err)
	}

	dhPub, err := rp.OutPublic.Contents()
	if err != nil {
		log.Fatalf("Failed to read TPM public key: %v", err)
	}

	ecDetail, err := dhPub.Parameters.ECCDetail()
	if err != nil {
		log.Fatalf("failed to get ecc public: %v", err)
	}

	eccUnique, err := dhPub.Unique.ECC()
	if err != nil {
		log.Fatalf("Failed to extract ECC point: %v", err)
	}

	ecdhPubKey, err := tpm2.ECDHPub(ecDetail, eccUnique)
	if err != nil {
		log.Fatalf("tpm2.ECDHPub failed: %v", err)
	}

	peerPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("Peer keygen failed: %v", err)
	}

	peerPubBytes := peerPriv.PublicKey().Bytes() // Uncompressed: 0x04 || X (32B) || Y (32B)

	// 5. Run ECDH_ZGen on the TPM using the peer's public X and Y coordinates
	zGenRsp, err := tpm2.ECDHZGen{
		KeyHandle: tpm2.NamedHandle{
			Handle: ecdhKey.ObjectHandle,
			Name:   ecdhKey.Name,
		},
		InPoint: tpm2.New2B(tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: peerPubBytes[1:33]},
			Y: tpm2.TPM2BECCParameter{Buffer: peerPubBytes[33:65]},
		}),
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("ECDHZGen failed: %v", err)
	}

	outPoint, err := zGenRsp.OutPoint.Contents()
	if err != nil {
		log.Fatalf("Failed to read OutPoint: %v", err)
	}
	// In NIST SP 800-56A / Go crypto/ecdh, the raw ECDH shared secret is the X coordinate
	ssX := outPoint.X.Buffer

	///
	// // 6. Compute the matching secret on the Peer side using the TPM's public key
	// tpmPub, err := rp.OutPublic.Contents()
	// if err != nil {
	// 	log.Fatalf("Failed to read TPM public key: %v", err)
	// }
	// tpmECCPoint, err := tpmPub.Unique.ECC()
	// if err != nil {
	// 	log.Fatalf("Failed to extract ECC point: %v", err)
	// }

	// //Reconstruct uncompressed SEC1 point (0x04 || X || Y) for Go's crypto/ecdh
	// tpmUncompressed := make([]byte, 1+len(tpmECCPoint.X.Buffer)+len(tpmECCPoint.Y.Buffer))
	// tpmUncompressed[0] = 0x04
	// copy(tpmUncompressed[1:], tpmECCPoint.X.Buffer)
	// copy(tpmUncompressed[1+len(tpmECCPoint.X.Buffer):], tpmECCPoint.Y.Buffer)

	// tpmGoPubKey, err := ecdh.P256().NewPublicKey(tpmUncompressed)
	// if err != nil {
	// 	log.Fatalf("Failed to parse TPM public key in Go: %v", err)
	// }

	// peerSharedSecret, err := peerPriv.ECDH(tpmGoPubKey)
	// if err != nil {
	// 	log.Fatalf("Peer ECDH failed: %v", err)
	// }
	// fmt.Println(peerSharedSecret)
	///

	// ssX = peerSharedSecret

	// 	h := sha3.New256()
	// h.Write(ssM)                   // 32-byte ML-KEM-768 shared secret
	// h.Write(ssX)                   // 32-byte P-256 ECDH shared secret (x-coordinate)
	// h.Write(ctX)                   // 65-byte uncompressed P-256 ephemeral public key (ciphertext)
	// h.Write(pkX)                   // 65-byte uncompressed P-256 recipient public key
	// h.Write([]byte("MLKEM768-P256")) // 13-byte ASCII domain separation label
	// sharedSecret := h.Sum(nil)     // 32-byte final hybrid shared secret

	pkX := ecdhPubKey.Bytes()

	fmt.Printf("ssM %d\n", len(ssM))
	fmt.Printf("ssX %d\n", len(ssX))
	fmt.Printf("ctX %d\n", len(ctX))
	fmt.Printf("pkX %d\n", len(pkX))
	fmt.Printf("aeadPayload %d\n", len(aeadPayload))

	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte("MLKEM768-P256"))
	ss := h.Sum(nil)
	ctxFromSS, err := KeyScheduleBase(kem, kdf, aead, ss, info)
	if err != nil {
		return nil, err
	}

	openedFromSS, err := ctxFromSS.Open(nil, aeadPayload)
	if err != nil {
		return nil, err
	}
	return openedFromSS, nil
}

// // function which directly opens a ciphertext with a recipient context and AAD
func NewRecipientHybrid(enc []byte, mlKEMKey mlkem.DecapsulationKey768, ecKEMKey ecdh.PrivateKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*KeyContext, error) {
	var encSize int

	switch kem.ID() {
	case hpke.MLKEM768X25519().ID():
		encSize = mlkem.CiphertextSize768 + curve25519.PointSize
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(enc) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected %d", encSize)
	}

	ctM := enc[:mlkem.CiphertextSize768]
	ctX := enc[mlkem.CiphertextSize768 : mlkem.CiphertextSize768+curve25519.PointSize]
	//aeadPayload := enc[mlkem.CiphertextSize768+curve25519.PointSize:]

	ssM, err := mlKEMKey.Decapsulate(ctM)
	if err != nil {
		return nil, err
	}

	peerPub, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, err
	}

	ssX, err := ecKEMKey.ECDH(peerPub)
	if err != nil {
		return nil, err
	}

	pkX := ecKEMKey.PublicKey().Bytes()
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte(xwingLabel))
	ss := h.Sum(nil)
	return KeyScheduleBase(kem, kdf, aead, ss, info)

}

// // https://www.rfc-editor.org/info/rfc9180/#name-key-encapsulation-mechanism
type dhkemParams struct {
	kemID   uint16
	nSecret uint16
	nEnc    uint16
	nPk     uint16
	nSk     uint16
	auth    bool
	hash    func() hash.Hash
}

func dhkemParamsForCurve(curve ecdh.Curve) (dhkemParams, error) {
	switch curve {
	case ecdh.P256():
		return dhkemParams{kemID: 0x0010, nSecret: 32, nEnc: 65, nPk: 65, nSk: 32, auth: true, hash: sha256.New}, nil
	case ecdh.P384():
		return dhkemParams{kemID: 0x0011, nSecret: 48, nEnc: 97, nPk: 97, nSk: 48, auth: true, hash: sha512.New384}, nil
	case ecdh.P521():
		return dhkemParams{kemID: 0x0012, nSecret: 64, nEnc: 133, nPk: 133, nSk: 66, auth: true, hash: sha512.New}, nil
	default:
		return dhkemParams{}, fmt.Errorf("unsupported ECDH curve: %v", curve)
	}
}
```