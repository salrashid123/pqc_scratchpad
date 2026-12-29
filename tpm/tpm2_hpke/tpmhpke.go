package tpmhpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"log"

	"crypto/mlkem"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	kmshpke "github.com/salrashid123/kms-hpke"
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

// https://www.rfc-editor.org/info/rfc9180/#name-key-encapsulation-mechanism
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
