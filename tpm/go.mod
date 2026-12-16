module main

go 1.27

require github.com/google/go-tpm v0.9.8

require (
	github.com/google/go-tpm-tools v0.4.9 // indirect
	golang.org/x/sys v0.38.0 // indirect
)

replace github.com/google/go-tpm => ./go-tpm
