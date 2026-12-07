package main

import (
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/hkdf"
)

/*
export AWS_ACCESS_KEY_ID=redacted
export AWS_SECRET_ACCESS_KEY=redacted
export AWS_REGION="us-east-2"
*/

var (
	keyID     = flag.String("keyID", "44bf6a95-1106-42bc-b6d8-fe1fc724c3f7", "kms key id")
	awsRegion = flag.String("region", "us-east-2", "AWS Region")
	publicKey = flag.String("publicKey", "certs/public.pem", "Public Key")

	mlkem512_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	mlkem768_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	mlkem1024_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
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

func main() {

	flag.Parse()

	ctx := context.Background()

	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		log.Fatalf("unable to load SDK config, %v", err)
	}

	kmsClient := kms.NewFromConfig(cfg)

	pubOut, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: keyID,
	})
	if err != nil {
		log.Fatalf("error getting publci key %v\n", err)
	}

	publicKeyBlock := pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubOut.PublicKey,
	}
	fmt.Println(pubOut.KeySpec)
	publicKeyPEM := pem.EncodeToMemory(&publicKeyBlock)

	fmt.Println(string(publicKeyPEM))

	err = os.WriteFile(*publicKey, []byte(publicKeyPEM), 0644)
	if err != nil {
		panic(err)
	}

	var pkix SubjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(publicKeyBlock.Bytes, &pkix); err != nil {
		fmt.Printf("error unmarshaling publicKey PEM to asn1: %v", err)
		os.Exit(1)
	} else if len(rest) != 0 {
		fmt.Printf("error unmarshaling public PEM; rest not null")
		os.Exit(1)
	}

	// now get a shared secret and run a kdf
	// if you are encrypting some data using mlkdem shared secret,
	//  the suggestion is to acquire a derivedKey from the sharedSecert via KDF

	var kemSharedSecret []byte
	var kemCipherText []byte
	switch pkix.Algorithm.Algorithm.String() {
	case mlkem768_OID.String():
		ek, err := mlkem.NewEncapsulationKey768(pkix.PublicKey.Bytes)
		if err != nil {
			fmt.Printf("error creating encapsulation key %v", err)
			os.Exit(1)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	case mlkem1024_OID.String():
		ek, err := mlkem.NewEncapsulationKey1024(pkix.PublicKey.Bytes)
		if err != nil {
			fmt.Printf("error creating encapsulation key %v", err)
			os.Exit(1)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	default:
		fmt.Printf("error unsupported algorithm %s", pkix.Algorithm.Algorithm.String())
		os.Exit(1)
	}

	// run a kdf on the sharedSecret
	salt := make([]byte, sha256.New().Size())
	_, err = rand.Read(salt)
	if err != nil {
		panic(err)
	}

	kdf := hkdf.New(sha256.New, kemSharedSecret, salt, nil)
	derivedKey := make([]byte, 32)
	_, err = io.ReadFull(kdf, derivedKey)
	if err != nil {
		panic(err)
	}

	fmt.Printf("DerivedKey: %s\n", hex.EncodeToString(derivedKey))

	// /// now decapsulate and then run a another kdef to get the derivedKey

	resp, err := kmsClient.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      keyID,
		SharedSecretCiphertextBlob: kemCipherText,
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
	})
	if err != nil {
		panic(err)
	}

	sharedSecret2 := resp.SharedSecret

	// now run kdf on the sharedSecret again
	kdf2 := hkdf.New(sha256.New, sharedSecret2, salt, nil)
	derivedKey2 := make([]byte, 32)
	_, err = io.ReadFull(kdf2, derivedKey2)
	if err != nil {
		panic(err)
	}
	fmt.Printf("DerivedKey: %s\n", hex.EncodeToString(derivedKey2))
	fmt.Println()
}
