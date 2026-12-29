package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
	tpmhpke "github.com/salrashid123/tpm-hpke"
)

var (
	dhprivkey = flag.String("dhprivkey", "certs/dh_private.pem", "Private Key")
	mlprivkey = flag.String("mlprivkey", "certs/ml_private.pem", "Private Key")
	pubkey    = flag.String("pubkey", "certs/hybrid_public.pem", "Public PEM Key")
	tpmPath   = flag.String("tpm-path", "127.0.0.1:2321", "Create: Path to the TPM device (character device or a Unix socket).")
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
	rwc, err := OpenTPM(*tpmPath)
	if err != nil {
		log.Fatalf("can't open TPM %q: %v", *tpmPath, err)
	}
	defer func() {
		if err := rwc.Close(); err != nil {
			log.Fatalf("can't close TPM %q: %v", *tpmPath, err)
		}
	}()
	rwr := transport.FromReadWriter(rwc)

	cmdPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(keyfile.ECCSRK_H2_Template),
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

	// create the DH p256 key

	dhkeyTemplate := tpm2.TPMTPublic{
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
				// KDF: tpm2.TPMTKDFScheme{
				// 	Scheme:  tpm2.TPMAlgKDF1SP80056A,
				// 	Details: tpm2.NewTPMUKDFScheme(tpm2.TPMAlgKDF1SP80056A, &tpm2.TPMSKDFSchemeKDF1SP80056A{HashAlg: tpm2.TPMAlgSHA256}),
				// },
			},
		),
	}

	dhkemResponse, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(dhkeyTemplate),
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create key %v", err)
	}

	dhKey, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
		},
		InPrivate: dhkemResponse.OutPrivate,
		InPublic:  dhkemResponse.OutPublic,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't load object %q: %v", *tpmPath, err)
	}

	defer func() {
		flushContextCmd := tpm2.FlushContext{
			FlushHandle: dhKey.ObjectHandle,
		}
		_, err = flushContextCmd.Execute(rwr)
	}()

	// ******************************************
	rp, err := tpm2.ReadPublic{
		ObjectHandle: dhKey.ObjectHandle,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create object TPM %q: %v", *tpmPath, err)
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

	dhPEMBytes, err := x509.MarshalPKIXPublicKey(ecdhPubKey)
	if err != nil {
		panic(err)
	}

	dhkf := keyfile.NewTPMKey(
		keyfile.OIDLoadableKey,
		dhkemResponse.OutPublic,
		dhkemResponse.OutPrivate,
		keyfile.WithParent(tpm2.TPMHandle(uint(tpm2.TPMRHOwner.HandleValue()))))

	var buf bytes.Buffer
	if err := keyfile.Encode(&buf, dhkf); err != nil {
		log.Fatal(err)
	}

	if err := os.WriteFile(*dhprivkey, buf.Bytes(), 0640); err != nil {
		log.Fatal(err)
	}

	flushContextCmd := tpm2.FlushContext{
		FlushHandle: dhKey.ObjectHandle,
	}
	_, err = flushContextCmd.Execute(rwr)

	dhPubPEM := pem.EncodeToMemory(
		&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: dhPEMBytes,
		},
	)

	fmt.Printf("%s\n", dhPubPEM)
	// create the MLKEM key

	mlkemkeyTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgMLKEM,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Decrypt:             true,
		},
		AuthPolicy: tpm2.TPM2BDigest{},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgMLKEM,
			&tpm2.TPMSMLKEMParms{
				ParameterSet: tpm2.TPMIMLKEMParam(tpm2.TPMMLKEM768),
			},
		),
	}

	mlkemResponse, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(mlkemkeyTemplate),
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create key %v", err)
	}

	mlKey, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
		},
		InPrivate: mlkemResponse.OutPrivate,
		InPublic:  mlkemResponse.OutPublic,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't load object %q: %v", *tpmPath, err)
	}

	defer func() {
		flushContextCmd := tpm2.FlushContext{
			FlushHandle: mlKey.ObjectHandle,
		}
		_, err = flushContextCmd.Execute(rwr)
	}()

	// ******************************************
	mlPub, err := tpm2.ReadPublic{
		ObjectHandle: mlKey.ObjectHandle,
	}.Execute(rwr)
	if err != nil {
		log.Fatalf("can't create object TPM %q: %v", *tpmPath, err)
	}

	mpub, err := mlPub.OutPublic.Contents()
	if err != nil {
		log.Fatalf("Failed to get Contents: %v", err)
	}
	kemDetail, err := mpub.Parameters.MLKEMDetail()
	if err != nil {
		log.Fatalf("Failed to get rsa details: %v", err)
	}
	fmt.Printf("KEM Type: %v\n", kemDetail.ParameterSet)

	kemu, err := mpub.Unique.KEM()
	if err != nil {
		log.Fatalf("Failed to get rsa unique: %v", err)
	}

	// encode as pem
	pux := &tpmhpke.SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: tpmhpke.MLKEM768_OID},
		PublicKey: asn1.BitString{
			Bytes:     kemu.Buffer,
			BitLength: len(kemu.Buffer) * 8,
		},
	}
	mlpubPEMBytes, err := asn1.Marshal(*pux)
	if err != nil {
		log.Fatal(err)
	}

	mlPubPEM := pem.EncodeToMemory(
		&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: mlpubPEMBytes,
		},
	)

	fmt.Printf("%s\n", mlPubPEM)

	mlkf := keyfile.NewTPMKey(
		keyfile.OIDLoadableKey,
		mlkemResponse.OutPublic,
		mlkemResponse.OutPrivate,
		keyfile.WithParent(tpm2.TPMHandle(uint(tpm2.TPMRHOwner.HandleValue()))))

	var mlbuf bytes.Buffer
	if err := keyfile.Encode(&mlbuf, mlkf); err != nil {
		log.Fatal(err)
	}

	if err := os.WriteFile(*mlprivkey, mlbuf.Bytes(), 0640); err != nil {
		log.Fatal(err)
	}

	mlflushContextCmd := tpm2.FlushContext{
		FlushHandle: mlKey.ObjectHandle,
	}
	_, err = mlflushContextCmd.Execute(rwr)

	flushContextprimary := tpm2.FlushContext{
		FlushHandle: primaryKey.ObjectHandle,
	}
	_, _ = flushContextprimary.Execute(rwr)

	// now write the hpke public key

	var keybt []byte
	//xwingPublic := append(encapsulationKeyBytes, epubKey.Bytes()...)

	ek, err := mlkem.NewEncapsulationKey768(kemu.Buffer)
	if err != nil {
		log.Fatal(err)
	}

	hybridPub, err := hpke.NewHybridPublicKey(ek, ecdhPubKey)
	if err != nil {
		panic(err)
	}

	keybt = hybridPub.Bytes() // append(ek.Bytes(), ecdhPubKey.Bytes()...)

	hpkesub := &tpmhpke.SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: tpmhpke.MLKEM768ECDHP256_OID},
		PublicKey: asn1.BitString{
			Bytes:     keybt,
			BitLength: len(keybt) * 8,
		},
	}
	hpkePEMBytes, err := asn1.Marshal(*hpkesub)
	if err != nil {
		log.Fatal(err)
	}

	hpkePubPEM := pem.EncodeToMemory(
		&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: hpkePEMBytes,
		},
	)

	if err := os.WriteFile(*pubkey, hpkePubPEM, 0640); err != nil {
		log.Fatal(err)
	}
}
