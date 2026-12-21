// """
// the following sample will do hpke encryption/decryption over some data where the KEM is XWING and is stored on GCP KMS
//  the sample below does not use crypto/hpke to do all this since that only deals with local keys
// for KMS the adaptger for crypto/hpke for KMS can be found here https://github.com/salrashid123/kms-hpke
//  however, XWING isn't supported https://github.com/golang/go/issues/78591
//   so this sample overrides crypto/hpke alltogether to do the full end to end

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
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"math"
	"slices"

	"crypto/hpke"
	"flag"
	"fmt"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"filippo.io/mlkem768/xwing"
	//"github.com/cloudflare/circl/kem/xwing"
)

var (
	kmsURI            = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	MLKEM768XWING_OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}

	publicMLKEMKey = `-----BEGIN PUBLIC KEY-----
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

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		panic(err)
	}
	defer kmsclient.Close()

	///////////// GET PUBLIC KEY
	log.Println("GET PUBLIC KEY")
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

	sh := sha256.Sum256(pukixAPI.PublicKey.Bytes)
	log.Printf("Public Key Hex from API %s\n", hex.EncodeToString(sh[:]))

	// or get it from the PEM
	var pukixFile SubjectPublicKeyInfo
	pubPEMblock, rest := pem.Decode([]byte(publicMLKEMKey))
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
	s := sha256.Sum256(pukixFile.PublicKey.Bytes)
	log.Printf("Public Key Hex from File %s\n", hex.EncodeToString(s[:]))
	log.Printf("%s\n", pem.EncodeToMemory(block))

	///////////// XWING NCAPSULATE/DECAPSULATE

	log.Println("XWING ENCAPSULATE/DECAPSULATE")
	// if you want to encapsulate by hand
	// xwing_pub_bytes := pukixFile.PublicKey.Bytes
	// pk_m_bytes := xwing_pub_bytes[:1184]
	// pk_x_bytes := xwing_pub_bytes[1184:]
	// pubKey := append(pk_m_bytes, pk_x_bytes...)
	// ct, ss, err := EncapsulateXWing(pubKey)

	// ct, ss, err := EncapsulateXWing(pukixFile.PublicKey.Bytes)
	// if err != nil {
	// 	panic(err)
	// }
	// fmt.Printf("XWING  Shared Secret: %x\n", ss)

	// or use
	// import 	"filippo.io/mlkem768/xwing"
	ct, ss, err := xwing.Encapsulate(pukixFile.PublicKey.Bytes)
	if err != nil {
		log.Fatalf("Encapsulation failed: %v", err)
	}
	fmt.Printf("XWING CipherText: %x\n", ct)

	fmt.Printf("XWING Shared Secret: %x\n", ss)

	resp, err := kmsclient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       *kmsURI,
		Ciphertext: ct,
	})
	if err != nil {
		panic(err)
	}

	fmt.Printf("XWING Derived shared secret %x\n", resp.SharedSecret)

	///////////// HPKE ENCRYPT/DECRYPT
	fmt.Println("=== MLKEM768-X25519 (X-Wing) + HKDF-SHA256 + AES-256-GCM ===")
	var sealed []byte
	var dataToEncrypt = []byte("some data to encrpt with hpke")
	info := []byte("example")

	// use crypto/hpke to encrypt
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	{
		publicKey, err := kem.NewPublicKey(pukixFile.PublicKey.Bytes)
		if err != nil {
			panic(err)
		}
		ct, err := hpke.Seal(publicKey, kdf, aead, info, dataToEncrypt)
		if err != nil {
			panic(err)
		}

		sealed = ct
	}
	fmt.Printf("HPKE Encrypted: %s", hex.EncodeToString(sealed))

	fmt.Printf("  sealed length: %d bytes (enc=%d + ct=%d)\n", len(sealed), xwingEncSize, len(sealed)-xwingEncSize)

	encPart, ctPart := sealed[:xwingEncSize], sealed[xwingEncSize:]

	// Decapsulate the encapsulated portion only using a direct KMS Call
	dresp, err := kmsclient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       *kmsURI,
		Ciphertext: encPart,
	})
	if err != nil {
		panic(err)
	}
	sharedSecret := dresp.SharedSecret

	// or get an XWING "private key" and decapsulate the same
	// xwingPriv, err := GetKMSXWingKey(*kmsURI, kmsclient)
	// if err != nil {
	// 	log.Fatal(err)
	// }
	// sharedSecret, err := xwingPriv.Decap(encPart)
	// if err != nil {
	// 	log.Fatal(err)
	// }

	// now reverse the hpke using the shared secret
	ctxFromSS, err := KeyScheduleBase(kemIDMLKEM768X25519, sharedSecret, info)
	if err != nil {
		log.Fatal(err)
	}
	openedFromSS, err := ctxFromSS.Open(nil, ctPart)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("decrypted via raw shared secret: %q\n", openedFromSS)

}

// the stuff below this line is complements of google antigravity.....

// HPKE algorithm identifiers (RFC 9180 Section 7 & draft-ietf-hpke-pq).
const (
	kemIDDHKEMX25519    uint16 = 0x0020 // DHKEM(X25519, HKDF-SHA256)
	kemIDMLKEM768X25519 uint16 = 0x647a // MLKEM768-X25519 (X-Wing)

	kdfIDHKDFSHA256 uint16 = 0x0001 // HKDF-SHA256
	aeadIDAES256GCM uint16 = 0x0002 // AES-256-GCM

	modeBase byte = 0x00

	aes256KeySize   = 32 // Nk
	aesGCMNonceSize = 12 // Nn
	hkdfSHA256Nh    = 32 // Nh
)

// -----------------------------------------------------------------------------
// RFC 9180 Section 4: LabeledExtract & LabeledExpand (HKDF-SHA256)
// -----------------------------------------------------------------------------

func labeledExtract(suiteID, salt []byte, label string, ikm []byte) ([]byte, error) {
	labeledIKM := make([]byte, 0, len("HPKE-v1")+len(suiteID)+len(label)+len(ikm))
	labeledIKM = append(labeledIKM, "HPKE-v1"...)
	labeledIKM = append(labeledIKM, suiteID...)
	labeledIKM = append(labeledIKM, label...)
	labeledIKM = append(labeledIKM, ikm...)
	// Note: crypto/hkdf.Extract takes (hash, secret/ikm, salt).
	return hkdf.Extract(sha256.New, labeledIKM, salt)
}

func labeledExpand(suiteID, prk []byte, label string, info []byte, length uint16) ([]byte, error) {
	labeledInfo := make([]byte, 0, 2+len("HPKE-v1")+len(suiteID)+len(label)+len(info))
	labeledInfo = binary.BigEndian.AppendUint16(labeledInfo, length)
	labeledInfo = append(labeledInfo, "HPKE-v1"...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, label...)
	labeledInfo = append(labeledInfo, info...)
	return hkdf.Expand(sha256.New, prk, string(labeledInfo), int(length))
}

func hpkeSuiteID(kemID, kdfID, aeadID uint16) []byte {
	id := make([]byte, 0, 10)
	id = append(id, "HPKE"...)
	id = binary.BigEndian.AppendUint16(id, kemID)
	id = binary.BigEndian.AppendUint16(id, kdfID)
	id = binary.BigEndian.AppendUint16(id, aeadID)
	return id
}

func kemSuiteID(kemID uint16) []byte {
	id := make([]byte, 0, 5)
	id = append(id, "KEM"...)
	id = binary.BigEndian.AppendUint16(id, kemID)
	return id
}

// -----------------------------------------------------------------------------
// KEM Interface & Implementations
// -----------------------------------------------------------------------------

// KEM abstracts the encapsulation side of a Key Encapsulation Mechanism.
type KEM interface {
	ID() uint16
	EncSize() int
	Encap(pkR []byte) (sharedSecret, enc []byte, err error)
}

// Decapsulator abstracts the private-key decapsulation side of a KEM.
// An external service (such as Cloud KMS) can implement just this interface.
type Decapsulator interface {
	KEM() KEM
	Decap(enc []byte) (sharedSecret []byte, err error)
}

// --- 2. MLKEM768-X25519 / X-Wing (draft-ietf-hpke-pq) ---

const (
	//	xwingLabel      = `\./` + `/^\` // 6-byte X-Wing combiner label: 0x5c2e2f2f5e5c
	xwingPubKeySize = mlkem.EncapsulationKeySize768 + 32
	xwingEncSize    = mlkem.CiphertextSize768 + 32
)

type xwingKEM struct{}

func (xwingKEM) ID() uint16   { return kemIDMLKEM768X25519 }
func (xwingKEM) EncSize() int { return xwingEncSize }

func xwingCombiner(ssPQ, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte(xwingLabel))
	return h.Sum(nil)
}

func (xwingKEM) Encap(pkRBytes []byte) (sharedSecret, enc []byte, err error) {
	if len(pkRBytes) != xwingPubKeySize {
		return nil, nil, fmt.Errorf("xwing: invalid public key length %d, want %d", len(pkRBytes), xwingPubKeySize)
	}
	ekPQ, err := mlkem.NewEncapsulationKey768(pkRBytes[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	pkXBytes := pkRBytes[mlkem.EncapsulationKeySize768:]
	pkX, err := ecdh.X25519().NewPublicKey(pkXBytes)
	if err != nil {
		return nil, nil, err
	}

	ssPQ, ctPQ := ekPQ.Encapsulate()

	skE, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := skE.ECDH(pkX)
	if err != nil {
		return nil, nil, err
	}
	ctX := skE.PublicKey().Bytes()

	sharedSecret = xwingCombiner(ssPQ, ssX, ctX, pkXBytes)
	enc = slices.Concat(ctPQ, ctX)
	return sharedSecret, enc, nil
}

type xwingPrivKey struct {
	hpke.PrivateKey
	crypto.Decapsulator
	kMSURI       string
	kMSClient    *kms.KeyManagementClient
	encapsulator crypto.Encapsulator
}

func GetKMSXWingKey(kmsURI string, kmsClient *kms.KeyManagementClient) (*xwingPrivKey, error) {
	return &xwingPrivKey{
		kMSURI:    kmsURI,
		kMSClient: kmsClient,
	}, nil
	// return newXWingPrivateKey(seed)
}

func (k *xwingPrivKey) KEM() KEM { return xwingKEM{} }

func (k *xwingPrivKey) PublicBytes() []byte {
	return k.encapsulator.Bytes()
	//return slices.Concat(k.dkPQ.EncapsulationKey().Bytes(), k.skX.PublicKey().Bytes())
}

func (k *xwingPrivKey) Decap(enc []byte) ([]byte, error) {
	if len(enc) != xwingEncSize {
		return nil, fmt.Errorf("xwing: invalid encapsulated key length %d, want %d", len(enc), xwingEncSize)
	}
	ctx := context.Background()
	resp, err := k.kMSClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       *kmsURI,
		Ciphertext: enc,
	})
	if err != nil {
		return nil, err
	}
	return resp.SharedSecret, nil

	// return xwingCombiner(ssPQ, ssX, ctX, k.skX.PublicKey().Bytes()), nil
}

// -----------------------------------------------------------------------------
// RFC 9180 Section 5: KeySchedule & Encryption Context (HKDF-SHA256 + AES-256-GCM)
// -----------------------------------------------------------------------------

// Context holds the HPKE symmetric state derived from KeyScheduleBase.
type Context struct {
	suiteID        []byte
	aead           cipher.AEAD
	baseNonce      []byte
	exporterSecret []byte
	seq            uint64
	exhausted      bool
}

// KeyScheduleBase implements RFC 9180 Section 5.1 for Mode Base with
// HKDF-SHA256 and AES-256-GCM.
//
// Accepting sharedSecret directly also makes it easy to pair with an external
// decapsulator (e.g., Cloud KMS Decapsulate).
func KeyScheduleBase(kemID uint16, sharedSecret, info []byte) (*Context, error) {
	sid := hpkeSuiteID(kemID, kdfIDHKDFSHA256, aeadIDAES256GCM)

	pskIDHash, err := labeledExtract(sid, nil, "psk_id_hash", nil)
	if err != nil {
		return nil, err
	}
	infoHash, err := labeledExtract(sid, nil, "info_hash", info)
	if err != nil {
		return nil, err
	}

	// key_schedule_context = mode (1B) || psk_id_hash (Nh) || info_hash (Nh)
	ksContext := make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
	ksContext = append(ksContext, modeBase)
	ksContext = append(ksContext, pskIDHash...)
	ksContext = append(ksContext, infoHash...)

	// secret = LabeledExtract(shared_secret, "secret", psk="")
	secret, err := labeledExtract(sid, sharedSecret, "secret", nil)
	if err != nil {
		return nil, err
	}

	key, err := labeledExpand(sid, secret, "key", ksContext, aes256KeySize)
	if err != nil {
		return nil, err
	}
	baseNonce, err := labeledExpand(sid, secret, "base_nonce", ksContext, aesGCMNonceSize)
	if err != nil {
		return nil, err
	}
	exporterSecret, err := labeledExpand(sid, secret, "exp", ksContext, hkdfSHA256Nh)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return &Context{
		suiteID:        sid,
		aead:           aead,
		baseNonce:      baseNonce,
		exporterSecret: exporterSecret,
	}, nil
}

func (c *Context) computeNonce() []byte {
	nonce := make([]byte, aesGCMNonceSize)
	// I2OSP(seq, Nn) puts the 64-bit big-endian counter in the final 8 bytes.
	binary.BigEndian.PutUint64(nonce[aesGCMNonceSize-8:], c.seq)
	for i := range nonce {
		nonce[i] ^= c.baseNonce[i]
	}
	return nonce
}

func (c *Context) incrementSeq() {
	if c.seq == math.MaxUint64 {
		c.exhausted = true
		return
	}
	c.seq++
}

// Seal encrypts plaintext with optional associated data and increments seq.
func (c *Context) Seal(aad, plaintext []byte) ([]byte, error) {
	if c.exhausted {
		return nil, errors.New("hpke: sequence number overflow")
	}
	ct := c.aead.Seal(nil, c.computeNonce(), plaintext, aad)
	c.incrementSeq()
	return ct, nil
}

// Open decrypts ciphertext with optional associated data and increments seq
// only on success (RFC 9180 Section 5.2).
func (c *Context) Open(aad, ciphertext []byte) ([]byte, error) {
	if c.exhausted {
		return nil, errors.New("hpke: sequence number overflow")
	}
	pt, err := c.aead.Open(nil, c.computeNonce(), ciphertext, aad)
	if err != nil {
		return nil, err
	}
	c.incrementSeq()
	return pt, nil
}

// Export implements RFC 9180 Section 5.3 Secret Export.
func (c *Context) Export(exporterContext []byte, length uint16) ([]byte, error) {
	return labeledExpand(c.suiteID, c.exporterSecret, "sec", exporterContext, length)
}

// -----------------------------------------------------------------------------
// High-Level Setup & Single-Shot Helpers (RFC 9180 Section 5.1 & Section 6)
// -----------------------------------------------------------------------------

// SetupBaseS establishes a sender context and returns the encapsulated key enc.
func SetupBaseS(kem KEM, pkR, info []byte) (enc []byte, ctx *Context, err error) {
	ss, enc, err := kem.Encap(pkR)
	if err != nil {
		return nil, nil, err
	}
	ctx, err = KeyScheduleBase(kem.ID(), ss, info)
	if err != nil {
		return nil, nil, err
	}
	return enc, ctx, nil
}

// SetupBaseR establishes a recipient context from enc and a Decapsulator.
func SetupBaseR(dec Decapsulator, enc, info []byte) (*Context, error) {
	ss, err := dec.Decap(enc)
	if err != nil {
		return nil, err
	}
	return KeyScheduleBase(dec.KEM().ID(), ss, info)
}

// SealSingleShot performs single-shot HPKE encryption returning enc || ct.
func SealSingleShot(kem KEM, pkR, info, aad, plaintext []byte) ([]byte, error) {
	enc, sender, err := SetupBaseS(kem, pkR, info)
	if err != nil {
		return nil, err
	}
	ct, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	return slices.Concat(enc, ct), nil
}

// OpenSingleShot performs single-shot HPKE decryption on enc || ct.
func OpenSingleShot(dec Decapsulator, info, aad, sealed []byte) ([]byte, error) {
	encSize := dec.KEM().EncSize()
	if len(sealed) < encSize {
		return nil, errors.New("hpke: ciphertext shorter than encapsulated key")
	}
	enc, ct := sealed[:encSize], sealed[encSize:]
	recipient, err := SetupBaseR(dec, enc, info)
	if err != nil {
		return nil, err
	}
	return recipient.Open(aad, ct)
}
