package tpmhpke

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

var (
	MLKEM512_OID         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	XWING_OID            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}
	MLKEM768ECDHP256_OID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 59}
)

const (
	MLKEM512  = "ML-KEM-512"
	MLKEM768  = "ML-KEM-768"
	MLKEM1024 = "ML-KEM-1024"
	XWING     = "X-WING"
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
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}
