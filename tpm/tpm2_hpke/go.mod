module github.com/salrashid123/tpm-hpke

go 1.28

toolchain go1.28rc1

require (
	github.com/foxboron/go-tpm-keyfiles v0.0.0-20260902202739-8c9c2d1005f4
	github.com/google/go-tpm v0.9.9-0.20260124013517-8f8f42cba0de
	github.com/salrashid123/kms-hpke v0.0.46
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.62.0
)

require (
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/google/go-tpm => ./go-tpm
