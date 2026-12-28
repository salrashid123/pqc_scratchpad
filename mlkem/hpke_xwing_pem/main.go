package main

import (
	"crypto/hpke"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"

	"flag"
	"fmt"

	kmshpke "github.com/salrashid123/kms-hpke"
)

// private xwing is just the seed used to derive  both the (ML-KEM-768 and X25519)
// $ openssl asn1parse -in priv-xwing.pem
//     0:d=0  hl=2 l=  52 cons: SEQUENCE
//     2:d=1  hl=2 l=   1 prim: INTEGER           :00
//     5:d=1  hl=2 l=  13 cons: SEQUENCE
//     7:d=2  hl=2 l=  11 prim: OBJECT            :1.3.6.1.4.1.62253.25722
//    20:d=1  hl=2 l=  32 prim: OCTET STRING      [HEX DUMP]:CE725CE4EB2CDC41FCCE369D328BC771EA4BB722D0140065BA37C6189D0B3D02

// the public xwing is the public part of the  mlkem and X25519 keys
//    $ openssl asn1parse -in pub-xwing.pem
//     0:d=0  hl=4 l=1236 cons: SEQUENCE
//     4:d=1  hl=2 l=  13 cons: SEQUENCE
//     6:d=2  hl=2 l=  11 prim: OBJECT            :1.3.6.1.4.1.62253.25722
//    19:d=1  hl=4 l=1217 prim: BIT STRING

const (
	rawPublicKeyXWING = "pub-xwing.pem"
	rawPrivateXWING   = "priv-xwing.pem"
)

func main() {

	flag.Parse()

	// read the public key in PEM format and print it out

	puPEMBytes, err := os.ReadFile(rawPublicKeyXWING)
	if err != nil {
		panic(err)
	}

	puBlock, rest := pem.Decode(puPEMBytes)
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}
	var pui kmshpke.SubjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(puBlock.Bytes, &pui); err != nil {
		panic(err)
	} else if len(rest) != 0 {
		fmt.Printf("error unmarshaling public PEM; rest not null")
		return
	}

	prPEMBytes, err := os.ReadFile(rawPrivateXWING)
	if err != nil {
		panic(err)
	}

	prBlock, rest := pem.Decode(prPEMBytes)
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	var pri kmshpke.PrivateKeyInfo
	if rest, err := asn1.Unmarshal(prBlock.Bytes, &pri); err != nil {
		panic(err)
	} else if len(rest) != 0 {
		fmt.Printf("error unmarshaling public PEM; rest not null")
		return
	}

	fmt.Printf("Private Key as seed: %s\n", hex.EncodeToString(pri.PrivateKey))
	fmt.Println()

	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()

	loadedPrivKey, err := kem.NewPrivateKey(pri.PrivateKey)
	if err != nil {
		panic(err)
	}

	//loadedPubKey := loadedPrivKey.PublicKey()

	loadedPubKey, err := kem.NewPublicKey(pui.PublicKey.Bytes)
	if err != nil {
		panic(err)
	}

	info := []byte("app-context")
	msg := []byte("secret payload")

	ciphertext, err := hpke.Seal(loadedPubKey, kdf, aead, info, msg)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Encrypted: %s\n", hex.EncodeToString(ciphertext))
	fmt.Println()
	plaintext, err := hpke.Open(loadedPrivKey, kdf, aead, info, ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Decrypted: %s\n", plaintext)
}
