package main

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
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
	mlkem758OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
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
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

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

	mlkemTemplate := tpm2.TPMTPublic{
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

	kemResponse, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: primaryKey.ObjectHandle,
			Name:   primaryKey.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(mlkemTemplate),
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
	pub, err := kemResponse.OutPublic.Contents()
	if err != nil {
		log.Fatalf("Failed to get Contents: %v", err)
	}
	kemDetail, err := pub.Parameters.MLKEMDetail()
	if err != nil {
		log.Fatalf("Failed to get rsa details: %v", err)
	}
	fmt.Printf("KEM Type: %v\n", kemDetail.ParameterSet)

	kemu, err := pub.Unique.KEM()
	if err != nil {
		log.Fatalf("Failed to get rsa unique: %v", err)
	}

	// encode as pem
	pux := &SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: mlkem758OID},
		PublicKey: asn1.BitString{
			Bytes:     kemu.Buffer,
			BitLength: len(kemu.Buffer) * 8,
		},
	}
	b, err := asn1.Marshal(*pux)
	if err != nil {
		log.Fatal(err)
	}
	akPubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: b,
	})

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
