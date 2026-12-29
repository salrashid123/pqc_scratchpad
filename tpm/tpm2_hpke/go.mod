module github.com/salrashid123/tpm-hpke

go 1.28

toolchain go1.28rc1

require (
	github.com/foxboron/go-tpm-keyfiles v0.0.0-20260902202739-8c9c2d1005f4
	github.com/google/go-tpm v0.9.9-0.20260124013517-8f8f42cba0de
	github.com/salrashid123/kms-hpke v0.0.47
)

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/google/go-tpm => ./go-tpm
