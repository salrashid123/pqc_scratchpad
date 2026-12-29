package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"net"
	"os"
	"slices"

	"flag"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
	tpmhpke "github.com/salrashid123/tpm-hpke"
)

var (
	privkey = flag.String("privkey", "", "Private Key")
	pubkey  = flag.String("pubkey", "", "Public PEM Key")
	keytype = flag.String("keytype", "ml768", "kem type ml768 ml1024 p256 p348 p521")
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
	pemBytes, err := os.ReadFile(*pubkey)
	if err != nil {
		panic(err)
	}

	// or get it from the PEM
	puBlock, rest := pem.Decode(pemBytes)
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	pubAny, err := x509.ParsePKIXPublicKey(puBlock.Bytes)
	if err != nil {
		panic(err)
	}

	var kem hpke.KEM
	var hpkePubKey hpke.PublicKey
	switch *keytype {
	case "ml768":
		kem = hpke.MLKEM768()
		encapKey, ok := pubAny.(crypto.Encapsulator)
		if !ok {
			fmt.Printf("unsupported public key type %T: not an ML-KEM encapsulator", pubAny)
			return
		}
		hpkePubKey, err = hpke.NewMLKEMPublicKey(encapKey)
		if err != nil {
			panic(err)
		}
	case "ml1024":
		kem = hpke.MLKEM1024()
		encapKey, ok := pubAny.(crypto.Encapsulator)
		if !ok {
			fmt.Printf("unsupported public key type %T: not an ML-KEM encapsulator", pubAny)
			return
		}
		hpkePubKey, err = hpke.NewMLKEMPublicKey(encapKey)
		if err != nil {
			panic(err)
		}

	case "p256":
		kem = hpke.DHKEM(ecdh.P256())
		ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			fmt.Errorf("key is not an ECDSA/EC public key")
			return
		}

		ecdhPub, err := ecdsaPub.ECDH()
		if err != nil {
			panic(err)
		}

		hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
		if err != nil {
			panic(err)
		}

	case "p348":
		kem = hpke.DHKEM(ecdh.P384())

		ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			fmt.Errorf("key is not an ECDSA/EC public key")
			return
		}

		ecdhPub, err := ecdsaPub.ECDH()
		if err != nil {
			panic(err)
		}

		hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())

		if err != nil {
			panic(err)
		}
	case "p521":
		kem = hpke.DHKEM(ecdh.P521())
		ecdsaPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			fmt.Errorf("key is not an ECDSA/EC public key")
			return
		}

		ecdhPub, err := ecdsaPub.ECDH()
		if err != nil {
			panic(err)
		}

		hpkePubKey, err = kem.NewPublicKey(ecdhPub.Bytes())
		if err != nil {
			panic(err)
		}
	default:
		log.Fatalf("unsupported kem size %s", *keytype)
	}

	kdf, aead := hpke.HKDFSHA256(), hpke.AES256GCM()

	info := []byte("app-context")
	msg := []byte("secret payload")

	ciphertext, err := hpke.Seal(hpkePubKey, kdf, aead, info, msg)
	if err != nil {
		panic(err)
	}
	fmt.Printf("ciphertext: %s\n", hex.EncodeToString(ciphertext))

	// ***************************************************

	privBYtes, err := os.ReadFile(*privkey)
	if err != nil {
		log.Fatalf("Failed to read keyfile: %v", err)
	}

	kf, err := keyfile.Decode(privBYtes)
	if err != nil {
		log.Fatalf("Failed to decode TPM keyfile: %v", err)
	}

	plaintext, err := tpmhpke.Open(rwr, kf, kem, kdf, aead, info, ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("plaintext: %s\n", string(plaintext))

	// Test with sender, recipient and AAD

	aad := []byte("myaad")

	enc, sender, err := hpke.NewSender(hpkePubKey, kdf, aead, info)
	if err != nil {
		log.Fatalf("error creating sender: %v", err)
	}

	sciphertext, err := sender.Seal(aad, msg)
	if err != nil {
		log.Fatalf("error sealing with sender: %v", err)
	}

	rdec, err := tpmhpke.NewRecipient(enc, rwr, kf, kem, kdf, aead, info)
	if err != nil {
		log.Fatalf("error getting recipient: %v", err)
	}

	dec, err := rdec.Open(aad, sciphertext)
	if err != nil {
		log.Fatalf("error opening with recipient: %v", err)
	}
	fmt.Printf("PlainText as recipient: %s\n", string(dec))

}
