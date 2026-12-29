package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"os"
	"slices"

	"flag"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
)

var (
	privkey = flag.String("privkey", "certs/key.pem", "Private Key")
	pubkey  = flag.String("pubkey", "certs/public.pem", "Public PEM Key")
	tpmPath = flag.String("tpm-path", "127.0.0.1:2321", "Create: Path to the TPM device (character device or a Unix socket).")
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

	// ************************************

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

	// ******************************************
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

	pubPEMBytes, err := x509.MarshalPKIXPublicKey(ecdhPubKey)
	if err != nil {
		panic(err)
	}

	akPubPEM := pem.EncodeToMemory(
		&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: pubPEMBytes,
		},
	)

	fmt.Printf("%s\n", akPubPEM)

	err = os.WriteFile(*pubkey, akPubPEM, 0644)
	if err != nil {
		log.Fatalf("Failed to write file: %v", err)
	}

	// ***************************************************

	kf := keyfile.NewTPMKey(
		keyfile.OIDLoadableKey,
		kemResponse.OutPublic,
		kemResponse.OutPrivate,
		keyfile.WithParent(tpm2.TPMHandle(uint(tpm2.TPMRHOwner.HandleValue()))))

	var buf bytes.Buffer
	if err := keyfile.Encode(&buf, kf); err != nil {
		log.Fatal(err)
	}

	// Write the encoded PEM bytes to disk
	if err := os.WriteFile(*privkey, buf.Bytes(), 0640); err != nil {
		log.Fatal(err)
	}

}
