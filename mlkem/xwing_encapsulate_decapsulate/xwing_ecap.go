package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"flag"
	"fmt"
)

var (
	MLKEM768XWING_OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}
)

//	PrivateKeyInfo ::= SEQUENCE {
//	  version                   Version,
//	  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//	  privateKey                PrivateKey,
//	  attributes           [0]  IMPLICIT Attributes OPTIONAL }
//
// Version ::= INTEGER
// PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
// PrivateKey ::= OCTET STRING
// Attributes ::= SET OF Attribute
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`                            // The actual key data, an OCTET STRING
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"` // Optional attributes
}

//	Attribute ::= SEQUENCE {
//	  attrType OBJECT IDENTIFIER,
//	  attrValues SET OF AttributeValue }
//
// AttributeValue ::= ANY
type Attribute struct {
	Type asn1.ObjectIdentifier
	// This should be a SET OF ANY, but Go's asn1 parser can't handle slices of
	// RawValues. Use value() to get an AnySet of the value.
	RawValue []asn1.RawValue `asn1:"set"`
}

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Raw       asn1.RawContent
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

	kem := hpke.MLKEM768X25519()
	privKey, err := kem.GenerateKey()
	if err != nil {
		panic(err)
	}
	pubKey := privKey.PublicKey()

	privBytes, err := privKey.Bytes()
	if err != nil {
		panic(err)
	}
	pubBytes := pubKey.Bytes()

	publicKey := SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: MLKEM768XWING_OID,
		},
		PublicKey: asn1.BitString{
			BitLength: len(pubBytes) * 8,
			Bytes:     pubBytes,
		},
	}
	ppkb, err := asn1.Marshal(publicKey)
	if err != nil {
		fmt.Printf("error marshalling key %v", err)
		return
	}
	publicKeyBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: ppkb,
	}
	pubPEM := pem.EncodeToMemory(publicKeyBlock)

	fmt.Printf("Public KEY \n%s\n", string(pubPEM))

	prKey := PrivateKeyInfo{
		Version: 0,
		PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: MLKEM768XWING_OID,
		},
		PrivateKey: privBytes,
	}
	prkb, err := asn1.Marshal(prKey)

	prKeyBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: prkb,
	}
	prPEM := pem.EncodeToMemory(prKeyBlock)

	fmt.Printf("PRIVATE KEY \n%s\n", string(prPEM))

	//////////////////////////////////////////////////////////

	ct, ss, err := EncapsulateXWing(pubBytes)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Ciphertext  Shared Secret: %x\n", ss)
	fmt.Printf("Ciphertext   %x\n", ct)

	pt, err := DecapsulateXWing(privBytes, ct)
	if err != nil {
		panic(err)
	}
	fmt.Printf("pt   %x\n", pt)

}

const (
	SeedSize       = 32
	CiphertextSize = mlkem.CiphertextSize768 + 32 // 1088 + 32 = 1120 bytes
	XWingLabel     = `\.//^\`                     // 0x5c2e2f2f5e5c
)

// DecapsulateXWing manually decapsulates a 1120-byte X-Wing ciphertext
// using a 32-byte X-Wing private seed per draft-connolly-cfrg-xwing-kem.
func DecapsulateXWing(skSeed []byte, ciphertext []byte) ([]byte, error) {
	if len(skSeed) != SeedSize {
		return nil, errors.New("xwing: invalid private key seed length")
	}
	if len(ciphertext) != CiphertextSize {
		return nil, errors.New("xwing: invalid ciphertext length")
	}

	// 1. Expand the 32-byte seed into 96 bytes via SHAKE256
	var expanded [96]byte
	shake := sha3.NewSHAKE256()
	shake.Write(skSeed)
	shake.Read(expanded[:])

	// 2. Reconstruct the ML-KEM-768 and X25519 private keys
	dkM, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, fmt.Errorf("xwing: mlkem key init failed: %w", err)
	}

	skX, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, fmt.Errorf("xwing: x25519 key init failed: %w", err)
	}
	pkX := skX.PublicKey().Bytes()

	// 3. Split the ciphertext into ML-KEM-768 (1088B) and X25519 (32B)
	ctM := ciphertext[:mlkem.CiphertextSize768]
	ctXBytes := ciphertext[mlkem.CiphertextSize768:]

	// 4. Decapsulate ML-KEM-768
	ssM, err := dkM.Decapsulate(ctM)
	if err != nil {
		return nil, fmt.Errorf("xwing: mlkem decapsulate failed: %w", err)
	}

	// 5. Perform X25519 ECDH (rejects low-order points automatically)
	ctX, err := ecdh.X25519().NewPublicKey(ctXBytes)
	if err != nil {
		return nil, fmt.Errorf("xwing: invalid x25519 ciphertext: %w", err)
	}
	ssX, err := skX.ECDH(ctX)
	if err != nil {
		return nil, fmt.Errorf("xwing: x25519 ecdh failed: %w", err)
	}

	// 6. Combine via SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)

	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctXBytes)
	h.Write(pkX)
	h.Write([]byte(xwingLabel))
	return h.Sum(nil), nil

}
