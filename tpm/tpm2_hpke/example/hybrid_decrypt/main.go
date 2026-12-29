package main

import (
	"crypto/hpke"
	"encoding/asn1"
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

	var pui tpmhpke.SubjectPublicKeyInfo
	_, err = asn1.Unmarshal(puBlock.Bytes, &pui)
	if err != nil {
		panic(err)
	}

	kem := hpke.MLKEM768P256()
	hpkePubKey, err := kem.NewPublicKey(pui.PublicKey.Bytes)
	if err != nil {
		log.Fatal(err)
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

	mlBytes, err := os.ReadFile(*mlprivkey)
	if err != nil {
		log.Fatalf("Failed to read keyfile: %v", err)
	}

	mlkf, err := keyfile.Decode(mlBytes)
	if err != nil {
		log.Fatalf("Failed to decode TPM keyfile: %v", err)
	}

	dhBytes, err := os.ReadFile(*dhprivkey)
	if err != nil {
		log.Fatalf("Failed to read keyfile: %v", err)
	}

	dkf, err := keyfile.Decode(dhBytes)
	if err != nil {
		log.Fatalf("Failed to decode TPM keyfile: %v", err)
	}

	plaintext, err := tpmhpke.OpenHybrid(rwr, mlkf, dkf, kem, kdf, aead, info, ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("plaintext: %s\n", string(plaintext))

	// // Test with sender, recipient and AAD

	aad := []byte("myaad")

	enc, sender, err := hpke.NewSender(hpkePubKey, kdf, aead, info)
	if err != nil {
		log.Fatalf("error creating sender: %v", err)
	}

	sciphertext, err := sender.Seal(aad, msg)
	if err != nil {
		log.Fatalf("error sealing with sender: %v", err)
	}

	rdec, err := tpmhpke.NewRecipientHybrid(enc, rwr, mlkf, dkf, kem, kdf, aead, info)
	if err != nil {
		log.Fatalf("error getting recipient: %v", err)
	}

	dec, err := rdec.Open(aad, sciphertext)
	if err != nil {
		log.Fatalf("error opening with recipient: %v", err)
	}
	fmt.Printf("PlainText as recipient: %s\n", string(dec))

}
