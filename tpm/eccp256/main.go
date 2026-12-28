package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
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
	tpmPath    = flag.String("tpm-path", "127.0.0.1:2321", "Path to the TPM device (character device or a Unix socket).")
	dataToSign = flag.String("datatosign", "foo", "data to sign")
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

	// create the MLKEM Key and load it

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
	tpmSharedSecret := outPoint.X.Buffer

	// 6. Compute the matching secret on the Peer side using the TPM's public key
	tpmPub, err := rp.OutPublic.Contents()
	if err != nil {
		log.Fatalf("Failed to read TPM public key: %v", err)
	}
	tpmECCPoint, err := tpmPub.Unique.ECC()
	if err != nil {
		log.Fatalf("Failed to extract ECC point: %v", err)
	}

	// Reconstruct uncompressed SEC1 point (0x04 || X || Y) for Go's crypto/ecdh
	tpmUncompressed := make([]byte, 1+len(tpmECCPoint.X.Buffer)+len(tpmECCPoint.Y.Buffer))
	tpmUncompressed[0] = 0x04
	copy(tpmUncompressed[1:], tpmECCPoint.X.Buffer)
	copy(tpmUncompressed[1+len(tpmECCPoint.X.Buffer):], tpmECCPoint.Y.Buffer)

	tpmGoPubKey, err := ecdh.P256().NewPublicKey(tpmUncompressed)
	if err != nil {
		log.Fatalf("Failed to parse TPM public key in Go: %v", err)
	}

	peerSharedSecret, err := peerPriv.ECDH(tpmGoPubKey)
	if err != nil {
		log.Fatalf("Peer ECDH failed: %v", err)
	}

	// 7. Verify both secrets match (pass this raw secret into HKDF before encrypting)
	fmt.Printf("Secrets match: %v\n", bytes.Equal(tpmSharedSecret, peerSharedSecret))
	fmt.Printf("Shared Secret (X): %x\n", tpmSharedSecret)

}
