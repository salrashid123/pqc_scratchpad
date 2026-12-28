package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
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
				CurveID: tpm2.TPMECCCurve25519,
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDH,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDH,
						&tpm2.TPMSKeySchemeECDH{
							HashAlg: tpm2.TPMAlgSHA256,
						},
					),
				},
			},
		),
		Unique: tpm2.NewTPMUPublicID(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCPoint{
				X: tpm2.TPM2BECCParameter{Buffer: nil},
				Y: tpm2.TPM2BECCParameter{Buffer: nil},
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
		log.Fatalf("can't create TPMECCCurve25519 %v", err)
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

}
