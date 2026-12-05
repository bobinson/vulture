package kem

import (
	"crypto/ecdh"
	"crypto/rand"
)

func Agree() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}
