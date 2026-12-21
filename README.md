# Post-Quantum Cryptography (PQC) scratchpad


This repo is just a collection of `PQC` tools and sample code.

* [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography)
* [crypto: post-quantum support roadmap](https://github.com/golang/go/issues/64537)

---

* [MLDSA](#mldsa)
  - [MLDSA with openssl](#mldsa-with-openssl)
  - [MLDSA Standard go](#mldsa-standard-go)
  - [MLDSA with CloudFlare CIRCL](#mldsa-with-cloudflare-circl)  
  - [JWT Signature](#jwt-signature)
  - [Google Cloud KMS PQC signature verification](#google-cloud-kms-pqc-signature-verification) 
  - [AWS KMS PQC signature verification](#aws-kms-pqc-signature-verification)
  - [HashiCorp Vault Enterprise](#hashicorp-vault-enterprise)   
  - [MLDSA x509 Certificate](#mldsa-x509-certificate)
* [MLKEM](#mlkem)
  - [Using standard go library](#mlkem-standard-go)
  - [Using circl library](#mlkem-circl-library)
  - [Using GCP KMS](#mlkem-gcpkms)  
  - [Using GCP KMS with XWING](#mlkem-gcpkms-xwing)    
  - [JSON Web Encryption (JWE)](#mlkem-json-web-encryption)
  - [Source random from Trusted Platform Module](#mlkem-tpm)
  - [Parse openssl PEM keys](#mlkem-parse-pem-keys)
  - [Issue x509 MLKEM Certificate](#mlkem-x509)
  - [MLKEM with Cryptographic Message Syntax (CMS)](#mlkem-cms-rfc9629)
  - [MLKEM Python](#mlkem-python)
  - [MLKEM CMS](#mlkem-cms)
* [SLH-DSA](#slh-dsa)
* [Trusted Platform Module PQC](#trusted-platform-module-pqc)
* [Openssl key formats](#openssl-key-formats)
  - [ML-KEM Format](#ml-kem-format)
  - [ML-DSA Format](#ml-dsa-format)
  - [PEM Key Conversion](#pem-key-conversion)
  - [Python PEM](#python-pem)
  - [crypto/mldsa package](#crypto-mldsa)
* [TLS](#tls)
  - [curl](#curl)
  - [envoy](#envoy)  
* [PKI](#pki)
    - [ML-DSA](#ml-dsa)
    - [ML-KEM](#ml-kem)
* [Docker Images](#docker-images)
  - [Openssl 3.5.0](#openssl-350)
  - [Openssl 3.4.1 with OQSProvider](#openssl-341-with-oqsprovider)
  - [OpenQuantumSafe Docker images](#openquantumsafe-docker-images)

---

shameless plug by the author

* [AEAD encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/go-pqc-wrapping)
* [Python AEAD encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/python_pqc_wrapping)
* [Json Web Encryption (JWE) using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/jwe-pqc)
* [golang-jwt for post quantum cryptography](https://github.com/salrashid123/golang-jwt-pqc)
* [OCICrypt Container Image Post Quantum Cryptography Provider](https://github.com/salrashid123/ocicrypt-pqc-keyprovider)
* [Generate MLKEM key using Trusted Platfrom Module as random number generator](https://gist.github.com/salrashid123/761101aa94e9b26b114390fd966b1358)

>> note, most if not all the examples uses the `bare-seed` format for the private keys. 

---

## MLDSA

Digital Signatures using [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

* [Internet X.509 Public Key Infrastructure: Algorithm Identifiers for ML-DSA](https://datatracker.ietf.org/doc/draft-ietf-lamps-dilithium-certificates/)
* [Composite ML-DSA For use in X.509 Public Key Infrastructure and CMS](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)
* [EVP_PKEY-ML-DSA](https://github.com/openssl/openssl/blob/master/doc/man7/EVP_PKEY-ML-DSA.pod)

### MLDSA with openssl

The following uses openssl to generate the PEM MLDSA key as `bare-seed`

```bash
# docker run -v /dev/urandom:/dev/urandom -v `pwd`/certs:/apps/certs  -ti salrashid123/openssl-pqs:3.5.0-dev
$ openssl pkey -in seed-only.pem  -provparam ml-dsa.output_formats=bare-seed   -out bare-seed.pem

$ cat bare-seed.pem 
-----BEGIN PRIVATE KEY-----
MDICAQAwCwYJYIZIAWUDBAMSBCBHyrl89opVNZkbZeUAILwgGhR9Aq88PlXl/wSV
0l6HVQ==
-----END PRIVATE KEY-----

$ openssl pkey -in bare-seed.pem -text

  ML-DSA-65 Private-Key:
  seed:
      47:ca:b9:7c:f6:8a:55:35:99:1b:65:e5:00:20:bc:
      20:1a:14:7d:02:af:3c:3e:55:e5:ff:04:95:d2:5e:
      87:55

$ openssl asn1parse -inform PEM -in bare-seed.pem 
    0:d=0  hl=2 l=  50 cons: SEQUENCE          
    2:d=1  hl=2 l=   1 prim: INTEGER           :00
    5:d=1  hl=2 l=  11 cons: SEQUENCE          
    7:d=2  hl=2 l=   9 prim: OBJECT            :ML-DSA-65
   18:d=1  hl=2 l=  32 prim: OCTET STRING      [HEX DUMP]:47CAB97CF68A5535991B65E50020BC201A147D02AF3C3E55E5FF0495D25E8755

### to get the public key
openssl pkey  -in bare-seed.pem   -pubout -out public.pem
```

### MLDSA standard go

`go1.27` supports `crypto/mldsa`!!!

- [Generating and verifying MLDSA signatures using standard go](https://github.com/salrashid123/pqc_scratchpad/tree/main/mldsa/std_go)

or use [https://pkg.go.dev/filippo.io/mldsa](https://pkg.go.dev/filippo.io/mldsa)

### MLDSA with Cloudflare CIRCL

If you want to use `github.com/cloudflare/circl/sign/mldsa/mldsa44` as the provider, see the [mldsa/circl](mldsa/circl/) folder

Note that `circl` library marshals private and public keys as a binary.  If you want to use this library to save as `bare-seed` format, you need to marshal it as standard a PEM format.


by defaut this library will save as `seed-only` and prefix a header with `ML-DSA-44` as PEM

```bash
-----BEGIN ML-DSA-65 PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIFJzUWfjlrlWwutVniJIvGkIMC1FCI4ZX2RV
Ao4BN3J3
-----END ML-DSA-65 PRIVATE KEY-----
```

if you want to convert the PEM to standard `bare-seed`, see the `mldsa/circl/main.go` snippet or the opensl commands below in `Openssl ML-DSA Format` section

If you are using openssl to convert to bare-seed, remember to remove the `ML-DSA-65` preamble

```bash
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIFJzUWfjlrlWwutVniJIvGkIMC1FCI4ZX2RV
Ao4BN3J3
-----END PRIVATE KEY-----
```

### JWT Signature

* [golang-jwt for post quantum cryptography](https://github.com/salrashid123/golang-jwt-pqc)
* [ML-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/)
* [JWT Thumbprint calculation for ML-DSA-44](https://gist.github.com/salrashid123/fed96fd8adc36c5ab090d680071869bc)

### Google Cloud KMS PQC signature verification

GCP KMS allows for certain PQC signatures and the following snippet will generate one and then use it to sign/verify in golang and openssl.

See:

* [GCP KMS PQC signing algorithms](https://cloud.google.com/kms/docs/algorithms#pqc_signing_algorithms)

```bash
export GCLOUD_USER=`gcloud config get-value core/account`
export PROJECT_ID=`gcloud config get-value core/project`

gcloud kms keys create mldsa1 --keyring=tkr1 \
   --location=us-central1 --purpose=asymmetric-signing    --default-algorithm=pq-sign-ml-dsa-65

gcloud kms keys add-iam-policy-binding mldsa1  \
        --keyring=tkr1 --location=us-central1  \
        --member=user:$GCLOUD_USER  --role=roles/cloudkms.signer

gcloud kms keys add-iam-policy-binding mldsa1 \
        --keyring=tkr1 --location=us-central1  \
        --member=user:$GCLOUD_USER  --role=roles/cloudkms.viewer

$ gcloud kms keys list --keyring=tkr1 --location=us-central1

NAME                                                                      PURPOSE          ALGORITHM                   PROTECTION_LEVEL  LABELS  PRIMARY_ID  PRIMARY_STATE
projects/core-eso/locations/us-central1/keyRings/tkr1/cryptoKeys/mldsa1   ASYMMETRIC_SIGN  PQ_SIGN_ML_DSA_65           SOFTWARE

echo -n "foo" > certs/plain.txt

## to sign
gcloud kms asymmetric-sign \
    --version 1 \
    --key mldsa1 \
    --keyring tkr1 \
    --location us-central1 \
    --input-file certs/plain.txt \
    --signature-file certs/signed.bin

## to recall the public key as b64 standard nist-pqc format
gcloud kms keys versions get-public-key 1  \
  --key=mldsa1 --keyring=tkr1   --location=us-central1 \
   --public-key-format=nist-pqc
```

To use golang and gcp kms to sign/verify, run

```bash
cd gcp_kms/
go run main.go --projectID=$PROJECT_ID
```

This will 

1. use GCP KMS to sign some data
2. use GCP KMS to download the public key
3. use [https://github.com/cloudflare/circl/tree/main/sign/mldsa](https://github.com/cloudflare/circl/tree/main/sign/mldsa) to convert the public key into PEM format
4. convert the PEM format key to include ASN Object identifer that openssl understands 
  * [issue#535:openssl parsing compatiblity issue for MLDSA](https://github.com/cloudflare/circl/issues/535)
5. Verify the signature using the public key

### AWS KMS PQC signature verification

To use [AWS KMS MLDSA](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html), first setup an MLDSA key and acquire the key-id and region.

In my case, it was:

```bash

export AWS_ACCESS_KEY_ID=redacted
export AWS_SECRET_ACCESS_KEY=redacted
export AWS_REGION="us-east-2"

$ aws kms describe-key --region=us-east-2 --key-id="37aca4ea-3915-441f-b03d-d90bad1eb45a" 
{
    "KeyMetadata": {
        "AWSAccountId": "291738redacted",
        "KeyId": "37aca4ea-3915-441f-b03d-d90bad1eb45a",
        "Arn": "arn:aws:kms:us-east-2:291738redacted:key/37aca4ea-3915-441f-b03d-d90bad1eb45a",
        "CreationDate": "2026-02-21T06:38:35.013000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "SIGN_VERIFY",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_DSA_65",
        "SigningAlgorithms": [
            "ML_DSA_SHAKE_256"
        ]
    }
}
```

you can get the public key using the awsCLI or running `example/ml-dsa-65-aws-kms/main.go`

```bash
aws kms get-public-key --region=us-east-2 --key-id="37aca4ea-3915-441f-b03d-d90bad1eb45a" --output text --query PublicKey > /tmp/PublicKey.b64
openssl enc -d -base64 -A -in /tmp/PublicKey.b64 -out /tmp/PublicKey.der
openssl pkey -inform DER -pubin -in /tmp/PublicKey.der -outform PEM -out certs/public.pem

### then to run the sample:
$ go run main.go --region=us-east-2 --keyID="37aca4ea-3915-441f-b03d-d90bad1eb45a"
```

### HashiCorp Vault Enterprise

HashiCorp Vault also support MLDSA but you have to use the "Enterprise" version.

The following demonstrates using the _trial_ Vault Enterprise 


```bash
### first get the root token and vault's address
export VAULT_TOKEN=hvs.CAESIKIBgCMQ_l3sJXdHEwwb6KfR9Q14buCX7bIqwA8YSE4YGicKImh2cy4xUGlHVVhBc2RzQ---redacted
export VAULT_ADDR="https://vault-cluster-public-vault-c305537c.8639af5b.z1.hashicorp.cloud:8200"
export VAULT_NAMESPACE="admin"

## enable the transit engine and create an mldsa-65 key

cd example/
vault secrets enable transit
vault policy write secrets-policy secrets_policy.hcl
vault policy write token-policy token_policy.hcl
vault write -f transit/keys/my-sign-key type=ml-dsa parameter_set=65


$ vault write -f transit/keys/my-sign-key type=ml-dsa parameter_set=65
      Key                       Value
      ---                       -----
      allow_plaintext_backup    false
      auto_rotate_period        0s
      deletion_allowed          false
      derived                   false
      exportable                false
      imported_key              false
      keys                      map[1:map[certificate_chain: creation_time:2026-05-26T14:37:45.456447107Z hybrid_public_key: name:ml-dsa-65 public_key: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]]
      latest_version            1
      min_available_version     0
      min_decryption_version    1
      min_encryption_version    0
      name                      my-sign-key
      parameter_set             65
      supports_decryption       false
      supports_derivation       false
      supports_encryption       false
      supports_signing          true
      type                      ml-dsa


#### now create a "end user" token (i.,e not root)
$ vault token create -policy=token-policy  -policy=secrets-policy

export VAULT_TOKEN=hvs.CAESIC5M9tE29uEq5_ms9-FgbevRmBzxkryS9PURZk0fgmk4GicKImh2cy5obU9LVXF2a052Q3N3R2lGQW5DR---redacted
export VAULT_ADDR="https://vault-cluster-public-vault-c305537c.8639af5b.z1.hashicorp.cloud:8200"
export VAULT_NAMESPACE="admin"

### test signing
PAYLOAD=$(echo -n "Hello, Vault" | base64)
vault write -format=json transit/sign/my-sign-key input="$PAYLOAD"

```

Now use it

```bash
$ go run main.go
```

note that you can't extract the public key at this point so what i ended up doing is generating the public key by 'reading' the vault structure using the following command 
`vault read transit/keys/my-sign-key` and marshalling it into PEM format

```bash
$ vault read transit/export/public-key/my-sign-key
        Error reading transit/export/public-key/my-sign-key: Error making API request.

        Namespace: admin/
        URL: GET https://vault-cluster-public-vault-c305537c.8639af5b.z1.hashicorp.cloud:8200/v1/transit/export/public-key/my-sign-key
        Code: 500. Errors:

        * 1 error occurred:
            * unknown key type ml-dsa for export type public-key
```


### MLDSA x509 Certificate

To issue x509 with openssl, see [x509 with mldsa](https://github.com/salrashid123/ca_scratchpad?tab=readme-ov-file#single-level-ca)

To just generate an mldsa key and sign using  `openssl3.5.0`,


```bash
## using the 'bare-seed' PEM format for the private key
openssl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=bare-seed   -out private.pem
openssl pkey -in private.pem -pubout -out public.pem

echo -n "bar" > /tmp/data.in.raw
openssl dgst -sign private.pem -out /tmp/data.out.signed /tmp/data.in.raw 
openssl dgst -verify public.pem -signature /tmp/data.out.signed  /tmp/data.in.raw  
```

## MLKEM

Key Encapsulation [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)

* [Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://datatracker.ietf.org/doc/draft-ietf-lamps-kyber-certificates/08/)
* [EVP_PKEY-ML-KEM](https://github.com/openssl/openssl/blob/master/doc/man7/EVP_PKEY-ML-KEM.pod)

* [Post Quantum Cryptography crypto/hpke Encryption wrapper for GCP and AWS KMS](https://github.com/salrashid123/kmshpke)
* [AEAD encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/go-pqc-wrapping)
* [Python AEAD encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/python_pqc_wrapping)
* [Generate MLKEM key using Trusted Platfrom Module as random number generator](https://gist.github.com/salrashid123/761101aa94e9b26b114390fd966b1358)

 For reference the basic flow is described here in [FIPS 203 (page 12)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)

![images/key_exchange.png](images/key_exchange.png)

### MLKEM Parse PEM Keys

To use openssl to generate keys and parse them, see the following and the example in go under `mlkem/openssl_parse`

```bash
## generate a key as 'seed-only'
openssl genpkey  -algorithm mlkem768 -provparam ml-kem.output_formats=bare-seed  -out priv-ml-kem-768-bare-seed.pem
openssl pkey  -in priv-ml-kem-768-bare-seed.pem  -pubout -out pub-ml-kem-768.pem

## encapsulate with public key
openssl pkeyutl -encap -inkey pub-ml-kem-768.pem  -secret /tmp/encap.dat -out /tmp/ctext.dat

## print shared key
cat /tmp/encap.dat | xxd -p -c 100
  ca08986c403dec7505bfcb214ad53c9a9af24d1547f5c87f74b785699b7eb94c

## decapsulate with private key and arrive at shared key
openssl pkeyutl -decap -inkey priv-ml-kem-768-bare-seed.pem  -in /tmp/ctext.dat | xxd -p -c 100
  ca08986c403dec7505bfcb214ad53c9a9af24d1547f5c87f74b785699b7eb94c
```

### MLKEM standard go

For golang, you can use `crypto/mlkem` package.  The following shows how to generate and arrive at shared keys

```bash
$ go run default/main.go 
  SharedSecret: kemShared (2dae99717ffe984dac326f695a28eaea4cb314addc9000d7c8ea19a53ce06062) 
  SharedSecret: kemShared (2dae99717ffe984dac326f695a28eaea4cb314addc9000d7c8ea19a53ce06062) 
```

### MLKEM CIRCL library

For golang, you can also use `"github.com/cloudflare/circl/kem/mlkem/mlkem768"` package though i don't know how to convert the keys back into a compatible format.  See the [mlkem/circl](mlkem/circl/) folder

### MLKEM GCP KMS

Using [GCP KMS MLKEM](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms) 

```bash
gcloud kms keyrings create kem_kr --location=global

gcloud kms keys create kem_key_1 \
    --keyring kem_kr \
    --location global \
    --purpose "key-encapsulation" \
    --default-algorithm ml-kem-768 \
    --protection-level "software"


gcloud kms keys versions get-public-key 1 \
    --key kem_key_1 \
    --keyring kem_kr \
    --location global  \
    --output-file /tmp/kem_pub.nist \
    --public-key-format nist-pqc
```

The extract the public key into PEM format:

```bash
$ openssl --version
  OpenSSL 3.5.0-dev  (Library: OpenSSL 3.5.0-dev )

### for ML-KEM-768
$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } | openssl asn1parse -inform DER -in -
    0:d=0  hl=4 l=1202 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :ML-KEM-768
   17:d=1  hl=4 l=1185 prim: BIT STRING        

$ cd example/
$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } \
   | openssl pkey -inform DER -pubin -pubout -out certs/public.pem
```

for an end to end example

```bash
cd mlkem/gcp_kms
$ go run main.go --kmsURI="projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
DerivedKey: b1aa84025e627eb6cab630314888b48d2a0ac216ea2bd6c2b9e08f41cbe2d577
DerivedKey: b1aa84025e627eb6cab630314888b48d2a0ac216ea2bd6c2b9e08f41cbe2d577

```

### MLKEM JSON Web Encryption

see 

* [Json Web Encryption (JWE) using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/jwe-pqc)

### MLKEM x509

at the time of writing 3/15/26, You can issue an mlkem x509 by **Overriding** standard go's crypto/x509 library (note this isn't recommended becasue its an override)...but just to see it, look at the `mlkem/issue_cert` folder

with openssl where the root is mldsa and the cert is mlkem you can issue an x509 without a CSR by using [-force_pubkey](https://docs.openssl.org/3.2/man1/openssl-x509/#certificate-output-options).  

Instead of forcing, presumably, you establish trust in the public key you want to embed by any other attestation 

```bash
git clone https://github.com/salrashid123/ca_scratchpad.git
cd ca_scratchpad/
mkdir -p ca/root-ca/private ca/root-ca/db crl certs
hmod 700 ca/root-ca/private
cp /dev/null ca/root-ca/db/root-ca.db
cp /dev/null ca/root-ca/db/root-ca.db.attr
echo 01 > ca/root-ca/db/root-ca.crt.srl
echo 01 > ca/root-ca/db/root-ca.crl.srl

## MLDSA Root CA
export SAN=single-root-ca
openssl genpkey -algorithm ML-DSA-44 -out ca/root-ca/private/root-ca.key
openssl req -new  -config single-root-ca.conf  -key ca/root-ca/private/root-ca.key    -out ca/root-ca.csr  
openssl ca -selfsign     -config single-root-ca.conf     -in ca/root-ca.csr     -out ca/root-ca.crt     -extensions root_ca_ext

## MLKEM key
export NAME=server
export SAN="DNS:server.domain.com"
openssl genpkey -algorithm mlkem768 -provparam ml-kem.output_formats=bare-seed   -out certs/$NAME.key
openssl pkey  -in certs/$NAME.key  -pubout -out certs/$NAME.pem

openssl x509 -new -CAkey ca/root-ca/private/root-ca.key  -CA ca/root-ca.crt \
  -force_pubkey certs/$NAME.pem -subj "/CN=my svc account Certificate"  -out certs/$NAME.crt
```

then you would see

```bash
$ openssl x509 -in certs/$NAME.crt -noout -text
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            3a:82:fa:e7:02:6b:3a:53:30:42:b8:34:96:96:80:75:f5:8b:50:99
        Signature Algorithm: ML-DSA-44                            <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<
        Issuer: C=US, O=Google, OU=Enterprise, CN=Single Root CA
        Validity
            Not Before: Mar  6 12:00:24 2026 GMT
            Not After : Apr  5 12:00:24 2026 GMT
        Subject: CN=my svc account Certificate
        Subject Public Key Info:
            Public Key Algorithm: ML-KEM-768  <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<
                ML-KEM-768 Public-Key:
                ek:
                    87:91:68:f5:ca:c5:e1:f9:88:b7:c6:9b
```

### MLKEM cms rfc9629

If you wanted to issue issue a cryptographic message formatted as the RFC9629, see the `mlkem/rfc9629` foldder

### MLKEM CMS

If you wanted to see a draft CMS format specific to MLKEM, see the `mlkem/draft-ietf-lams-cms-kyber-13` folder


### MLKEM GCP-KMS

see the `mlkem/gcp_ksm_xwing` folder

### MLKEM Python

For an example in python, see `mlkem/python` folder`

### MLKEM TPM

Finally,  you can use a TPM to generate the keyapir.  See the `mlkem/tpm` folder here

* [https://github.com/salrashid123/pqc_scratchpad/tree/main/mlkem/tpm](https://github.com/salrashid123/pqc_scratchpad/tree/main/mlkem/tpm)

the idea is that the `d`, `z` parameters are random values from a TPM and fed into the algorithm here:

* [Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)



```
7.1 ML-KEM Key Generation
The key generation algorithm ML-KEM.KeyGen for ML-KEM (Algorithm 19) accepts no input,
generates randomness internally, and produces an encapsulation key and a decapsulation key.
While the encapsulation key can be made public, the decapsulation key shall remain private.
The seed (𝑑,𝑧) generated in steps 1 and 2 of ML-KEM.KeyGen can be stored for later expansion using ML-KEM.KeyGen_internal (see Section 3.3). As the seed can be used to compute
the decapsulation key, it is sensitive data and shall be treated with the same safeguards as a
decapsulation key (see SP 800-227 [1]).
Algorithm 19 ML-KEM.KeyGen()
Generates an encapsulation key and a corresponding decapsulation key.

Output: encapsulation key ek ∈ 𝔹384𝑘+32.
Output: decapsulation key dk ∈ 𝔹768𝑘+96. $

1: 𝑑 ←− 𝔹32 ▷ 𝑑 is 32 random bytes (see Section 3.3) <<<<<<<<<<<<<<<
2: 𝑧 ←− 𝔹32 ▷ 𝑧 is 32 random bytes (see Section 3.3) <<<<<<<<<<<<<<<
3: if 𝑑 == NULL or 𝑧 == NULL then
4: return ⊥ ▷ return an error indication if random bit generation failed
5: end if
6: (ek,dk) ← ML-KEM.KeyGen_internal(𝑑,𝑧) ▷ run internal key generation algorithm
```

## SLH-DSA

At the moment (3/7/25), its available in the opessl provider:

```bash
docker run -v /dev/urandom:/dev/urandom -ti salrashid123/openssl-pqs:3.5.0-dev

  openssl genpkey -algorithm SLH-DSA-SHA2-128s -provparam ml-kem.output_formats=bare-seed  -out bare-seed.pem
  openssl pkey -in bare-seed.pem -pubout -out public.pem
  openssl pkey -in bare-seed.pem -text 
```

If you wanted to read in a `bare-seed` keyfile using `https://pkg.go.dev/github.com/cloudflare/circl@v1.6.2/sign/slhdsa` then sign/verify, see [slhdsa/](slhdsa/) folder

## Trusted Platform Module PQC

`TPM rev.185` specifications defines `MLDSA/MLKEM` support.  The folder under [tpm/](tpm/) describes a patch you can apply to go-tpm to test the structures.  Note its an unsupported patch.

## Openssl key formats

Openssl PEM files encodes a custom 'format' prefix as shown 

* [ml_kem_codecs.c](https://github.com/openssl/openssl/blob/master/providers/implementations/encode_decode/ml_kem_codecs.c)
* [ml_dsa_codecs.c](https://github.com/openssl/openssl/blob/master/providers/implementations/encode_decode/ml_dsa_codecs.c)

>> note, just use the `bare-seed` format, IMO

also see

* [OpenSSL Position and Plans on Private Key Formats for the ML-KEM and ML-DSA Post-quantum (PQ) Algorithms](https://openssl-library.org/post/2025-01-21-blog-positionandplans/)
* [Let’s All Agree to Use Seeds as ML-KEM Keys](https://words.filippo.io/ml-kem-seeds/)

### ML-KEM Format

For example, if you generated the key with a `seed-only`, the PEM file will have a prefix of `0x8040` for the raw key:

```bash
$  openssl asn1parse -inform PEM -in  example/certs/seed-only-768.pem 
    0:d=0  hl=2 l=  84 cons: SEQUENCE          
    2:d=1  hl=2 l=   1 prim: INTEGER           :00
    5:d=1  hl=2 l=  11 cons: SEQUENCE          
    7:d=2  hl=2 l=   9 prim: OBJECT            :ML-KEM-768
   18:d=1  hl=2 l=  66 prim: OCTET STRING      [HEX DUMP]:804067E6BC81C846808002CED71BBF8A8C4195AF2A37614C4C81C0B649601B29BEAA33CBFF214A0DC459749362C8B3D4DD7C754A0D611D51D3449C2FA47C1DC49C5E
```

while the suggested format is the `bare-seed`

```bash
$  openssl asn1parse -inform PEM -in  example/certs/bare-seed-768.pem 
    0:d=0  hl=2 l=  82 cons: SEQUENCE          
    2:d=1  hl=2 l=   1 prim: INTEGER           :00
    5:d=1  hl=2 l=  11 cons: SEQUENCE          
    7:d=2  hl=2 l=   9 prim: OBJECT            :ML-KEM-768
   18:d=1  hl=2 l=  64 prim: OCTET STRING      [HEX DUMP]:67E6BC81C846808002CED71BBF8A8C4195AF2A37614C4C81C0B649601B29BEAA33CBFF214A0DC459749362C8B3D4DD7C754A0D611D51D3449C2FA47C1DC49C5E
```

For a list of all prefixes for mlkem

```cpp
static const ML_COMMON_PKCS8_FMT ml_kem_768_p8fmt[NUM_PKCS8_FORMATS] = {
    { "seed-priv",  0x09aa, 0, 0x308209a6, 0x0440, 6, 0x40, 0x04820960, 0x4a, 0x0960, 0,      0,     },
    { "priv-only",  0x0964, 0, 0x04820960, 0,      0, 0,    0,          0x04, 0x0960, 0,      0,     },
    { "oqskeypair", 0x0e04, 0, 0x04820e00, 0,      0, 0,    0,          0x04, 0x0960, 0x0964, 0x04a0 },
    { "seed-only",  0x0042, 2, 0x8040,     0,      2, 0x40, 0,          0,    0,      0,      0,     },
    { "bare-priv",  0x0960, 4, 0,          0,      0, 0,    0,          0,    0x0960, 0,      0,     },
    { "bare-seed",  0x0040, 4, 0,          0,      0, 0x40, 0,          0,    0,      0,      0,     },
};
```

Note, you can extract the `seed` from a key using openssl:

```bash
$ openssl pkey -in example/certs/seed-only-768.pem -text

      ML-KEM-768 Private-Key:
      seed:
         67:e6:bc:81:c8:46:80:80:02:ce:d7:1b:bf:8a:8c:
         41:95:af:2a:37:61:4c:4c:81:c0:b6:49:60:1b:29:
         be:aa:33:cb:ff:21:4a:0d:c4:59:74:93:62:c8:b3:
         d4:dd:7c:75:4a:0d:61:1d:51:d3:44:9c:2f:a4:7c:
         1d:c4:9c:5e
```

Which as hex is `67E6BC81C846808002CED71BBF8A8C4195AF2A37614C4C81C0B649601B29BEAA33CBFF214A0DC459749362C8B3D4DD7C754A0D611D51D3449C2FA47C1DC49C5E`

Since in go we'd ultimately need the  the `bare-seed` key, you'll need to convert it

```bash
## create a key with default seed-priv (implicitly by default or by specifying  ml-kem.output_formats )
openssl genpkey  -algorithm mlkem768   -out priv-ml-kem-768-seed-priv.pem
openssl asn1parse -in priv-ml-kem-768-seed-priv.pem

openssl genpkey  -algorithm mlkem768 \
   -provparam ml-kem.output_formats=seed-priv \
   -out priv-ml-kem-768-seed-priv.pem

openssl asn1parse -in priv-ml-kem-768-seed-priv.pem

## print the  seed
openssl pkey -in priv-ml-kem-768-seed-priv.pem -text  

   ML-KEM-768 Private-Key:
   seed:
      bf:bd:29:76:bd:01:87:e3:75:0e:5c:46:4e:fc:e0:
      5a:0a:b6:ca:0a:b4:0c:f7:c4:90:08:1b:54:83:1f:
      12:18:25:50:15:7f:49:e0:24:7b:92:b7:b9:b2:de:
      49:21:74:53:71:9a:81:71:c6:cd:15:83:23:da:d2:
      c6:6d:ef:2b

### now convert
openssl pkey -in priv-ml-kem-768-seed-priv.pem \
   -provparam ml-kem.output_formats=bare-seed \
   -out priv-ml-kem-768-bare-seed.pem

### and veify the seed is the same
openssl pkey -in priv-ml-kem-768-bare-seed.pem -text
   ML-KEM-768 Private-Key:
   seed:
      bf:bd:29:76:bd:01:87:e3:75:0e:5c:46:4e:fc:e0:
      5a:0a:b6:ca:0a:b4:0c:f7:c4:90:08:1b:54:83:1f:
      12:18:25:50:15:7f:49:e0:24:7b:92:b7:b9:b2:de:
      49:21:74:53:71:9a:81:71:c6:cd:15:83:23:da:d2:
      c6:6d:ef:2b
```

### ML-DSA Format

for `ml-dsa-65` from [ml_dsa_codecs.c](https://github.com/openssl/openssl/blob/master/providers/implementations/encode_decode/ml_dsa_codecs.c#L160C1-L160C72) 

```cpp
static const ML_COMMON_PKCS8_FMT ml_dsa_65_p8fmt[NUM_PKCS8_FORMATS] = {
    {
        "seed-only",
        0x0022,
        2,
        0x8020,               <<<<<<<<<<<<<<<<<<<<<
        0,
        2,
        0x20,
        0,
        0,
        0,
        0,
        0,
    },
```

so if you generate an mldsa using go

```bash
cd mldsa/seed_only

$ docker run -v /dev/urandom:/dev/urandom -v `pwd`/certs:/apps/certs  -ti salrashid123/openssl-pqs:3.5.0-dev 

$ openssl asn1parse -in certs/pub-ml-dsa.pem 
    0:d=0  hl=4 l=1970 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :ML-DSA-65
   17:d=1  hl=4 l=1953 prim: BIT STRING

### note the 8020 prefix
$ openssl asn1parse -in certs/priv-ml-dsa.pem 
    0:d=0  hl=2 l=  52 cons: SEQUENCE          
    2:d=1  hl=2 l=   1 prim: INTEGER           :00
    5:d=1  hl=2 l=  11 cons: SEQUENCE          
    7:d=2  hl=2 l=   9 prim: OBJECT            :ML-DSA-65
   18:d=1  hl=2 l=  34 prim: OCTET STRING      [HEX DUMP]:802052735167E396B956C2EB559E2248BC6908302D45088E195F6455028E01377277


$ cat certs/priv-ml-dsa.pem 
-----BEGIN ML-DSA-65 PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIFJzUWfjlrlWwutVniJIvGkIMC1FCI4ZX2RV
Ao4BN3J3
-----END ML-DSA-65 PRIVATE KEY-----

### remove the prefix

$ cat certs/priv-ml-dsa-raw.pem 
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIFJzUWfjlrlWwutVniJIvGkIMC1FCI4ZX2RV
Ao4BN3J3
-----END PRIVATE KEY-----

### to convert to bare-seed
# openssl pkey -in certs/priv-ml-dsa-raw.pem   -provparam ml-dsa.output_formats=bare-seed -out certs/priv-ml-dsa-bare-seed.pem

## sign/verify
echo "This is the message to be signed." > /tmp/message.txt

openssl dgst -sign certs/priv-ml-dsaraw.pem  -out /tmp/signature.bin /tmp/message.txt

openssl dgst -verify certs/pub-ml-dsa.pem  -signature /tmp/signature.bin /tmp/message.txt
```

### PEM Key Conversion

The following will generate a new keypair using go `mldsa` package and write the keys to a file.

Note that we're writing the **seed only** as the private key

to convert with openssl from one format to another use the `-provparam ml-kem.output_formats=` parameter

```bash
## create a key with default seed-priv (implicitly by default or by specifying  ml-kem.output_formats )
openssl genpkey  -algorithm mlkem768   -out priv-ml-kem-768-seed-priv.pem
openssl asn1parse -in priv-ml-kem-768-seed-priv.pem

openssl genpkey  -algorithm mlkem768 \
   -provparam ml-kem.output_formats=seed-priv \
   -out priv-ml-kem-768-seed-priv.pem
openssl asn1parse -in priv-ml-kem-768-seed-priv.pem

## print the  seed
openssl pkey -in priv-ml-kem-768-seed-priv.pem -text  

   ML-KEM-768 Private-Key:
   seed:
      bf:bd:29:76:bd:01:87:e3:75:0e:5c:46:4e:fc:e0:
      5a:0a:b6:ca:0a:b4:0c:f7:c4:90:08:1b:54:83:1f:
      12:18:25:50:15:7f:49:e0:24:7b:92:b7:b9:b2:de:
      49:21:74:53:71:9a:81:71:c6:cd:15:83:23:da:d2:
      c6:6d:ef:2b

### now convert
openssl pkey -in priv-ml-kem-768-seed-priv.pem \
   -provparam ml-kem.output_formats=bare-seed \
   -out priv-ml-kem-768-bare-seed.pem

### and veify the seed is the same
openssl pkey -in priv-ml-kem-768-bare-seed.pem -text
   ML-KEM-768 Private-Key:
   seed:
      bf:bd:29:76:bd:01:87:e3:75:0e:5c:46:4e:fc:e0:
      5a:0a:b6:ca:0a:b4:0c:f7:c4:90:08:1b:54:83:1f:
      12:18:25:50:15:7f:49:e0:24:7b:92:b7:b9:b2:de:
      49:21:74:53:71:9a:81:71:c6:cd:15:83:23:da:d2:
      c6:6d:ef:2b
```

This repo also contains an unsupported guess at what [rfc9629](https://www.rfc-editor.org/rfc/rfc9629.html) looks like

### Python PEM 

The [mlkem/python](mlkem/python/) folder contains a sample to read the PEM files directly in python

Note, only `bare-seed` PEM private keys are supported

```bash
#### https://github.com/open-quantum-safe/liboqs-python
# export OQS_INSTALL_PATH=/path/to/liboqs
virtualenv env 
source env/bin/activate 
pip3 install pem asn1tools
git clone --depth=1 https://github.com/open-quantum-safe/liboqs-python
cd liboqs-python
pip install .


$ python3 kem_key_parser.py 
liboqs-python faulthandler is disabled
Decoded PrivateKeyInfo:
bare seed from pem private key 67e6bc81c846808002ced71bbf8a8c4195af2a37614c4c81c0b649601b29beaa33cbff214a0dc459749362c8b3d4dd7c754a0d611d51d3449c2fa47c1dc49c5e
Decoded subjectPublicKey:
Shared secretes coincide: True
```
### Crypto MLDSA

the `mldsa/std_go` folder contains a sample application which exercises the proposal [#77626](https://github.com/golang/go/issues/77626)

It uses code from [https://github.com/FiloSottile/mldsa](https://github.com/FiloSottile/mldsa)

Eventually, this will be in the standard go branch so I'll update the samples here as well as update `golang-jwt-pqc` 

## TLS

For TLS, the key exchange can use a `ML-KEM` as shown here:

* [X25519MLKEM768 client server in go](https://github.com/salrashid123/ml-kem-tls-keyexchange)

while the certificate signature can use `ML-DSA`.  The certificates in the `mldsa/x509/` folder uses this signature scheme:

```bash
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 2 (0x2)
        Signature Algorithm: ML-DSA-44
        Issuer: C=US, O=Google, OU=Enterprise, CN=Single Root CA
        Validity
            Not Before: Feb 17 17:36:32 2025 GMT
            Not After : Feb 17 17:36:32 2035 GMT
        Subject: C=US, O=Google, OU=Enterprise, CN=server.domain.com
        Subject Public Key Info:
            Public Key Algorithm: ML-DSA-44  <<<<<<<<<<<<<<<<<<<<<<<<<<<<<
                ML-DSA-44 Public-Key:
                pub:
                    7c:e6:e4:4b:.....
```

Then for key exchange with openssl, set the `-curves=X25519MLKEM768`

To test a client/server with openssl where the certificate 

```bash
cd mldsa/

### run server
$ docker run -v /dev/urandom:/dev/urandom -v `pwd`/certs:/apps/certs --net=host -ti salrashid123/openssl-pqs:3.5.0-dev

  openssl s_server  -accept 8081    -tls1_3      -key certs/server.key -cert certs/server.crt -curves X25519MLKEM768   -www -trace

### run client
$ docker run -v /dev/urandom:/dev/urandom -v `pwd`/certs:/apps/certs --net=host -ti salrashid123/openssl-pqs:3.5.0-dev

  openssl s_client -connect localhost:8081 --servername  server.domain.com  -tls1_3 -curves X25519MLKEM768   --trace 
```

Then for key exchange, you'll notice `X25519MLKEM768`

```bash
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 1210
    ServerHello, Length=1206
      server_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0x8994AA65
        random_bytes (len=28): 25EC949FCA8BCA01BA9D5FE8BEFD0EBD15CF9A09C6043E832F5E377A
      session_id (len=32): 52FE38957B58B19EA15082E7612C3BBAA8391495ADD4B5335001AD23F0B78396
      cipher_suite {0x13, 0x02} TLS_AES_256_GCM_SHA384
      compression_method: No Compression (0x00)
      extensions, length = 1134
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=1124
            NamedGroup: X25519MLKEM768 (4588)                  <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<
            key_exchange:  (len=1120): E56779A73A10B66A1AEE597374F0231F....
```

While the certificate returned used the `ML-DSA` algorithm:

```bash
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 2445
  Inner Content Type = Handshake (22)
    CertificateVerify, Length=2424
      Signature Algorithm: mldsa44 (0x0904) 
      Signature (len=2420): 0A86BE0E95077266EB0....
```

For TLSLogs, see [mldsa/tls_logs](mldsa/tls_logs)

### curl

To test if a server has pqs enabled, you can use the [curl oqs Dockerfile](https://github.com/open-quantum-safe/oqs-demos/blob/main/curl/Dockerfile):

```bash
### test with openquantumsafe server
docker run -ti openquantumsafe/curl curl -vk --curves p521_kyber1024  https://test.openquantumsafe.org/CA.crt

 ## * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / p521_kyber1024 / id-ecPublicKey

### test with aws
docker run -ti openquantumsafe/curl curl -vk   https://kms.us-west-1.amazonaws.com

  ## * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / p384_kyber768 / RSASSA-PSS
```

### envoy

If you want to enforce MLKEM key exchange using envoy inbound and outboud, see `mlkem/envoy/` folder and run as

see [issue/33941](https://github.com/envoyproxy/envoy/issues/33941)

```bash
docker cp `docker create envoyproxy/envoy-dev:latest`:/usr/local/bin/envoy .

./envoy -c envoy_1.yaml -l trace

## then use openssl to display the key exchange
openssl s_client -connect localhost:8081 --servername http.domain.com  -tls1_3 -curves X25519MLKEM768   --trace

GET /get HTTP/1.1
Host: localhost:8081
```


## PKI

### ML-DSA

The certificates above uses ML-DSA signatures which you can generate using the openssl providers shown below and by specifying the scheme see [ca_scratchpad](https://github.com/salrashid123/ca_scratchpad)

```bash
docker run -v /dev/urandom:/dev/urandom  -ti salrashid123/openssl-pqs:3.5.0-dev

git clone https://github.com/salrashid123/ca_scratchpad.git
cd ca_scratchpad

mkdir -p ca/root-ca/private ca/root-ca/db crl certs
chmod 700 ca/root-ca/private
cp /dev/null ca/root-ca/db/root-ca.db
cp /dev/null ca/root-ca/db/root-ca.db.attr

echo 01 > ca/root-ca/db/root-ca.crt.srl
echo 01 > ca/root-ca/db/root-ca.crl.srl

export SAN=single-root-ca

openssl genpkey -algorithm ML-DSA-44 \
      -out ca/root-ca/private/root-ca.key

openssl req -new  -config single-root-ca.conf  -key ca/root-ca/private/root-ca.key \
   -out ca/root-ca.csr  

openssl ca -selfsign     -config single-root-ca.conf  \
   -in ca/root-ca.csr     -out ca/root-ca.crt  \
   -extensions root_ca_ext
```

SLso see

* [Architecting PKI Hierarchies for Graceful PQ Migration](https://pkic.org/events/2025/pqc-conference-austin-us/WED_BREAKOUT_1200_Mike-Ounsworth_Architecting-PKI-Hierarchies-for-Graceful-PQ-Migration.pdf)

### ML-KEM

For `ML-KEM` you can create a certificate based on draft [Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/)

For golang see [mlkem/issue_cert/](mlkem/issue_cert/)

```bash
docker run -v /dev/urandom:/dev/urandom  -ti salrashid123/openssl-pqs:3.5.0-dev

git clone https://github.com/salrashid123/ca_scratchpad.git
cd ca_scratchpad

mkdir -p ca/root-ca/private ca/root-ca/db crl certs
chmod 700 ca/root-ca/private
cp /dev/null ca/root-ca/db/root-ca.db
cp /dev/null ca/root-ca/db/root-ca.db.attr

echo 01 > ca/root-ca/db/root-ca.crt.srl
echo 01 > ca/root-ca/db/root-ca.crl.srl

export SAN=single-root-ca

openssl genpkey -algorithm ML-DSA-44 \
      -out ca/root-ca/private/root-ca.key

openssl req -new  -config single-root-ca.conf  -key ca/root-ca/private/root-ca.key \
   -out ca/root-ca.csr  

openssl ca -selfsign     -config single-root-ca.conf  \
   -in ca/root-ca.csr     -out ca/root-ca.crt  \
   -extensions root_ca_ext

# openssl genpkey  -algorithm mlkem768 -provparam ml-kem.output_formats=bare-seed  -out priv-ml-kem-768-bare-seed.pem
# openssl pkey  -in priv-ml-kem-768-bare-seed.pem  -pubout -out pub-ml-kem-768.pem


wget https://raw.githubusercontent.com/salrashid123/pqc_scratchpad/refs/heads/main/mlkem/certs/pub-ml-kem-768.pem

cat > key.conf << EOF
[ kem_ext ]
keyUsage                = critical,keyEncipherment
basicConstraints        = CA:false
subjectKeyIdentifier    = hash
authorityKeyIdentifier  = keyid:always
subjectAltName          = DNS:key1.domain.com
EOF


openssl x509 -new -CAkey ca/root-ca/private/root-ca.key \
   -CA ca/root-ca.crt -force_pubkey pub-ml-kem-768.pem -subj "/CN=ML-KEM Certificate" -out ml-kem.crt -extfile key.conf -extensions kem_ext

openssl x509 -noout -text -in ml-kem.crt

openssl x509 -pubkey -noout -in ml-kem.crt

openssl asn1parse -inform PEM -in ml-kem.crt
```

This will generate an x509 like this.  Notice the signer is `ml-dsa-44` and the key is `Public Key Algorithm: ML-KEM-768`

```bash
# openssl x509 -noout -text -in ml-kem.crt
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            67:6a:d4:93:80:25:a6:d5:0b:5d:b4:0a:9e:bf:30:c7:ea:d4:96:f4
        Signature Algorithm: ML-DSA-44
        Issuer: C=US, O=Google, OU=Enterprise, CN=Single Root CA
        Validity
            Not Before: Feb 26 22:03:39 2025 GMT
            Not After : Mar 28 22:03:39 2025 GMT
        Subject: CN=ML-KEM Certificate
        Subject Public Key Info:
            Public Key Algorithm: ML-KEM-768
                ML-KEM-768 Public-Key:
                ek:
                    ba:da:2d:03:99:ca:8....
        X509v3 extensions:
            X509v3 Key Usage: critical
                Key Encipherment
            X509v3 Basic Constraints: 
                CA:FALSE
            X509v3 Subject Key Identifier: 
                CF:51:CC:7C:3E:B2:B0:6D:6D:A0:2A:0F:AB:7F:7C:86:AF:84:0A:78
            X509v3 Authority Key Identifier: 
                FA:5A:E1:FC:76:BF:E2:D2:9D:D9:88:47:BF:33:1A:76:DA:99:BC:6E
            X509v3 Subject Alternative Name: 
                DNS:key1.domain.com
    Signature Algorithm: ML-DSA-44
    Signature Value:
        03:2d:ea:fd:db:01:a0:a6,,,,
```

## Docker images

Openssl with the built-in PQC support as well as the  [oqs-provider](https://github.com/open-quantum-safe/oqs-provider) can be found on dockerhub or built from scratch:

### Openssl 3.5.0

```bash
docker build -t salrashid123/openssl-pqs:3.5.0-dev -f Dockerfile .
docker run -v /dev/urandom:/dev/urandom -ti salrashid123/openssl-pqs:3.5.0-dev

  openssl -version
    OpenSSL 3.5.0-dev  (Library: OpenSSL 3.5.0-dev )
```


### Openssl 3.4.1 with OQSProvider

```bash
docker build -t salrashid123/openssl-pqs:3.5.0-oqsprovider  -f Dockerfile.provider .
docker run -v /dev/urandom:/dev/urandom -ti salrashid123/openssl-pqs:3.5.0-oqsprovider 

  openssl list -kem-algorithms --provider oqsprovider
```

### OpenQuantumSafe Docker images

[Open Quantum Safe interop test server for quantum-safe cryptography](https://test.openquantumsafe.org/)


---
