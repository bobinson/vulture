package kem

import "crypto/mlkem"

func NewKey() (*mlkem.DecapsulationKey1024, error) {
	return mlkem.GenerateKey1024()
}
