package main

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"log"
	"net"
	"slices"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
)

const ()

var (
	tpmPath = flag.String("tpm-path", "127.0.0.1:2321", "Path to the TPM device (character device or a Unix socket).")
)

var TPMDEVICES = []string{"/dev/tpm0", "/dev/tpmrm0"}

func OpenTPM(path string) (io.ReadWriteCloser, error) {
	if slices.Contains(TPMDEVICES, path) {
		return tpmutil.OpenTPM(path)
	} else {
		return net.Dial("tcp", path)
	}
}

func main() {
	flag.Parse()

	log.Println("======= Init  ========")

	rwc, err := OpenTPM(*tpmPath)
	if err != nil {
		log.Fatalf("can't open TPM %q: %v", *tpmPath, err)
	}
	defer func() {
		rwc.Close()
	}()

	rwr := transport.FromReadWriter(rwc)

	log.Printf("======= createPrimary ========")

	cmdPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.RSASRKTemplate),
	}
	primaryKey, err := cmdPrimary.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create primary %v", err)
	}

	defer func() {
		flushContextCmd := tpm2.FlushContext{
			FlushHandle: primaryKey.ObjectHandle,
		}
		_, _ = flushContextCmd.Execute(rwr)
	}()
	// const TPMAlgHKDF tpm2.TPMAlgID = 0x000B
	ecdhTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Decrypt:             true,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				CurveID: tpm2.TPMECCNistP256,
				Symmetric: tpm2.TPMTSymDefObject{
					Algorithm: tpm2.TPMAlgNull,
				},
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDH,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDH,
						&tpm2.TPMSKeySchemeECDH{
							HashAlg: tpm2.TPMAlgSHA256,
						},
					),
				},
				KDF: tpm2.TPMTKDFScheme{
					Scheme:  tpm2.TPMAlgHKDF,
					Details: tpm2.NewTPMUKDFScheme(tpm2.TPMAlgHKDF, &tpm2.TPMSKDFSchemeHKDF{HashAlg: tpm2.TPMAlgSHA256}),
				},
			},
		),
	}

	kemResponse, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(ecdhTemplate),
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create TPMECCNistP256 %v", err)
	}

	ecdhKey, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
		},
		InPrivate: kemResponse.OutPrivate,
		InPublic:  kemResponse.OutPublic,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't load object %q: %v", *tpmPath, err)
	}

	defer func() {
		flushContextCmd := tpm2.FlushContext{
			FlushHandle: ecdhKey.ObjectHandle,
		}
		_, err = flushContextCmd.Execute(rwr)
	}()

	//*****

	rp, err := tpm2.ReadPublic{
		ObjectHandle: ecdhKey.ObjectHandle,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create object TPM %q: %v", *tpmPath, err)
	}

	tpmPub, err := rp.OutPublic.Contents()
	if err != nil {
		log.Fatalf("Failed to read TPM public key: %v", err)
	}

	ecDetail, err := tpmPub.Parameters.ECCDetail()
	if err != nil {
		log.Fatalf("failed to get ecc public: %v", err)
	}

	eccUnique, err := tpmPub.Unique.ECC()
	if err != nil {
		log.Fatalf("Failed to extract ECC point: %v", err)
	}

	ecdhPubKey, err := tpm2.ECDHPub(ecDetail, eccUnique)
	if err != nil {
		log.Fatalf("tpm2.ECDHPub failed: %v", err)
	}

	b, err := x509.MarshalPKIXPublicKey(ecdhPubKey)
	if err != nil {
		panic(err)
	}

	akPubPEM := pem.EncodeToMemory(
		&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: b,
		},
	)

	fmt.Printf("%s\n", akPubPEM)

	// encapsulate *and* decapsulate locally just to test
	// r, err := tpm2.Encapsulate{
	// 	KeyHandle: tpm2.NamedHandle{
	// 		Handle: ecdhKey.ObjectHandle,
	// 		Name:   ecdhKey.Name,
	// 	},
	// }.Execute(rwr)
	// if err != nil {
	// 	log.Fatalf("can't encapsulate %q: %v", *tpmPath, err)
	// }
	// fmt.Println("Encapsulate Direct")
	// fmt.Printf("CipherText %s\n", base64.StdEncoding.EncodeToString(r.CipherText.Buffer))
	// fmt.Printf("SharedSecret %s\n", base64.StdEncoding.EncodeToString(r.SharedSecret.Buffer))

	// ///  now decapsulate
	// fmt.Println()
	// fmt.Println("Decapsulate")
	// dcapResp, err := tpm2.Decapsulate{
	// 	KeyHandle: tpm2.NamedHandle{
	// 		Handle: ecdhKey.ObjectHandle,
	// 		Name:   ecdhKey.Name,
	// 	},
	// 	CipherText: r.CipherText,
	// }.Execute(rwr)
	// if err != nil {
	// 	log.Fatalf("can't decapsulate %q: %v", *tpmPath, err)
	// }
	// fmt.Printf("SharedSecret from direct decapsulation %s\n", base64.StdEncoding.EncodeToString(dcapResp.SharedSecret.Buffer))

	fmt.Println("Encapsulate with the TPM's ecdh public key")

	sharedSecret, ciphertext, err := Encapsulate(ecdhPubKey)
	if err != nil {
		panic(err)
	}
	fmt.Printf("CipherText %s\n", base64.StdEncoding.EncodeToString(ciphertext))
	fmt.Printf("SharedSecret %s\n", base64.StdEncoding.EncodeToString(sharedSecret))

	///  now decapsulate
	fmt.Println()
	fmt.Println("Decapsulate")
	dcapRespdirect, err := tpm2.Decapsulate{
		KeyHandle: tpm2.NamedHandle{
			Handle: ecdhKey.ObjectHandle,
			Name:   ecdhKey.Name,
		},
		CipherText: tpm2.TPM2BKEMCipherText{
			Buffer: ciphertext,
		},
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't decapsulate %q: %v", *tpmPath, err)
	}
	fmt.Printf("Decapsulate with TPM %s\n", base64.StdEncoding.EncodeToString(dcapRespdirect.SharedSecret.Buffer))

}

type dhkemParams struct {
	kemID   uint16
	nSecret uint16
	hash    func() hash.Hash
}

func dhkemParamsForCurve(curve ecdh.Curve) (dhkemParams, error) {
	switch curve {
	case ecdh.P256():
		return dhkemParams{kemID: 0x0010, nSecret: 32, hash: sha256.New}, nil
	case ecdh.P384():
		return dhkemParams{kemID: 0x0011, nSecret: 48, hash: sha512.New384}, nil
	case ecdh.P521():
		return dhkemParams{kemID: 0x0012, nSecret: 64, hash: sha512.New}, nil
	case ecdh.X25519():
		return dhkemParams{kemID: 0x0020, nSecret: 32, hash: sha256.New}, nil
	default:
		return dhkemParams{}, fmt.Errorf("unsupported ECDH curve: %v", curve)
	}
}

// Encapsulate implements TPM 2.0 Part 1 (v185) Section 44.4.2 (RFC 9180 DHKEM Encap).
// Given the recipient's ECDH public key pkR, it returns (sharedSecret, ciphertext),
// where ciphertext is pkE_serialized.
func Encapsulate(recipientPub *ecdh.PublicKey) (sharedSecret, ciphertext []byte, err error) {
	if recipientPub == nil {
		return nil, nil, errors.New("recipient public key is nil")
	}

	params, err := dhkemParamsForCurve(recipientPub.Curve())
	if err != nil {
		return nil, nil, err
	}

	// 1. Generate ephemeral key pair (skE, pkE).
	skE, err := recipientPub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ephemeral key: %w", err)
	}

	// 2. Compute dh = DH(skE, pkR).
	// For NIST P-curves, crypto/ecdh returns the big-endian X coordinate padded
	// to field size; for X25519, the 32-byte little-endian X coordinate.
	dh, err := skE.ECDH(recipientPub)
	if err != nil {
		return nil, nil, fmt.Errorf("computing ECDH shared secret: %w", err)
	}

	// 3. Serialize pkE and pkR:
	//    - NIST P-curves: 0x04 || X || Y (SEC 1 uncompressed, big-endian)
	//    - X25519:        32-byte little-endian X coordinate
	pkESerialized := skE.PublicKey().Bytes()
	pkRSerialized := recipientPub.Bytes()

	// 4. kem_context = pkE_serialized || pkR_serialized.
	kemContext := make([]byte, 0, len(pkESerialized)+len(pkRSerialized))
	kemContext = append(kemContext, pkESerialized...)
	kemContext = append(kemContext, pkRSerialized...)

	// 5. shared_secret = ExtractAndExpand(dh, kem_context) per RFC 9180.
	sharedSecret, err = extractAndExpand(params, dh, kemContext)
	if err != nil {
		return nil, nil, fmt.Errorf("deriving shared secret: %w", err)
	}

	// 6. Return shared_secret, pkE_serialized.
	return sharedSecret, pkESerialized, nil
}

func extractAndExpand(p dhkemParams, dh, kemContext []byte) ([]byte, error) {
	// suite_id = "KEM" || I2OSP(kem_id, 2)
	suiteID := binary.BigEndian.AppendUint16([]byte("KEM"), p.kemID)

	// eae_prk = LabeledExtract("", "eae_prk", dh)
	// labeled_ikm = "HPKE-v1" || suite_id || "eae_prk" || dh
	labeledIKM := make([]byte, 0, len("HPKE-v1")+len(suiteID)+len("eae_prk")+len(dh))
	labeledIKM = append(labeledIKM, "HPKE-v1"...)
	labeledIKM = append(labeledIKM, suiteID...)
	labeledIKM = append(labeledIKM, "eae_prk"...)
	labeledIKM = append(labeledIKM, dh...)

	eaePRK, err := hkdf.Extract(p.hash, labeledIKM, nil)
	if err != nil {
		return nil, err
	}

	// shared_secret = LabeledExpand(eae_prk, "shared_secret", kem_context, Nsecret)
	// labeled_info = I2OSP(Nsecret, 2) || "HPKE-v1" || suite_id || "shared_secret" || kem_context
	labeledInfo := make([]byte, 0, 2+len("HPKE-v1")+len(suiteID)+len("shared_secret")+len(kemContext))
	labeledInfo = binary.BigEndian.AppendUint16(labeledInfo, p.nSecret)
	labeledInfo = append(labeledInfo, "HPKE-v1"...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, "shared_secret"...)
	labeledInfo = append(labeledInfo, kemContext...)

	return hkdf.Expand(p.hash, eaePRK, string(labeledInfo), int(p.nSecret))
}
