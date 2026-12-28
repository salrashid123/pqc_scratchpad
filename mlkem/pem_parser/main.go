package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

const (
	rawPublicKey768  = "pub-ml-kem-768-public.pem"
	rawPrivateKey768 = "priv-ml-kem-768-private.pem"
)

func main() {
	// MLKEM PUBLIC

	pubBytes, err := os.ReadFile(rawPublicKey768)
	if err != nil {
		panic(err)
	}

	// now use standard go
	pubBlock, _ := pem.Decode(pubBytes)
	parsedPub, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		panic(err)
	}
	ek := parsedPub.(*mlkem.EncapsulationKey768)

	prBytes, err := os.ReadFile(rawPrivateKey768)
	if err != nil {
		panic(err)
	}

	prBlock, _ := pem.Decode(prBytes)
	parsedPR, err := x509.ParsePKCS8PrivateKey(prBlock.Bytes)
	if err != nil {
		panic(err)
	}

	dk := parsedPR.(*mlkem.DecapsulationKey768)

	ss, ciphertext := ek.Encapsulate()

	ss2, err := dk.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}

	// Verify both parties derived the exact same 32-byte shared secret
	fmt.Printf("Secrets match: %v\n", bytes.Equal(ss, ss2))
	fmt.Printf("Shared Secret: %x\n", ss)

}
