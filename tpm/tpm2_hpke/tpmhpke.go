package tpmhpke

import (
	"crypto/ecdh"
	"crypto/hpke"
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
	kmshpke "github.com/salrashid123/kms-hpke"
	// kmshpke "github.com/salrashid123/kms-hpke"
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

	ctxFromSS, err := kmshpke.KeyScheduleBase(kem, kdf, aead, dcapRespdirect.SharedSecret.Buffer, info)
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
func NewRecipient(enc []byte, rwr transport.TPM, kemKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*kmshpke.KeyContext, error) {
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

	return kmshpke.KeyScheduleBase(kem, kdf, aead, dcapRespdirect.SharedSecret.Buffer, info)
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

	// run ecdh exchange using the peer's public key...for now just use p256
	curve := ecdh.P256()
	peerPubKey, err := curve.NewPublicKey(ctX)
	if err != nil {
		log.Fatalf("Invalid public key bytes: %v", err)
	}

	peerPubBytes := peerPubKey.Bytes()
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
	// // Compute the matching secret on the Peer side using the TPM's public key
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

	pkX := ecdhPubKey.Bytes()

	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte("MLKEM768-P256"))
	ss := h.Sum(nil)
	ctxFromSS, err := kmshpke.KeyScheduleBase(kem, kdf, aead, ss, info)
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
func NewRecipientHybrid(enc []byte, rwr transport.TPM, mlKEMKey *keyfile.TPMKey, ecKEMKey *keyfile.TPMKey, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*kmshpke.KeyContext, error) {
	var encSize int

	switch kem.ID() {
	case hpke.MLKEM768P256().ID():
		encSize = hybridEncSize //mlkem.CiphertextSize768 + ecdh.
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(enc) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected %d", encSize)
	}

	ctM := enc[:mlkem.CiphertextSize768]
	ctX := enc[mlkem.CiphertextSize768 : mlkem.CiphertextSize768+p256PointSize]
	//aeadPayload := ciphertext[mlkem.CiphertextSize768+p256PointSize:]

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

	// run ecdh exchange using the peer's public key...for now just use p256
	curve := ecdh.P256()
	peerPubKey, err := curve.NewPublicKey(ctX)
	if err != nil {
		log.Fatalf("Invalid public key bytes: %v", err)
	}

	peerPubBytes := peerPubKey.Bytes()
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

	pkX := ecdhPubKey.Bytes()

	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte("MLKEM768-P256"))
	ss := h.Sum(nil)
	return kmshpke.KeyScheduleBase(kem, kdf, aead, ss, info)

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
