package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func setup() (*tls.Config, error) {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	_ = sha1.Sum([]byte("x"))
	return &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}, nil
}
