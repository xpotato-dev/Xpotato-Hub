package main

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestLocalCertificateRoles(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	s, e := newPair(true, now)
	if e != nil {
		t.Fatal(e)
	}
	c, e := newPair(false, now)
	if e != nil {
		t.Fatal(e)
	}
	if s.fingerprint == c.fingerprint {
		t.Fatal("same fingerprint")
	}
	for i, p := range []pair{s, c} {
		block, _ := pem.Decode(p.cert)
		if block == nil {
			t.Fatal("certificate")
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		if e = cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); e != nil {
			t.Fatal(e)
		}
		keyBlock, _ := pem.Decode(p.key)
		if keyBlock == nil {
			t.Fatal("key")
		}
		if _, e = x509.ParsePKCS8PrivateKey(keyBlock.Bytes); e != nil {
			t.Fatal(e)
		}
		if !cert.NotAfter.Equal(now.Add(days * 24 * time.Hour)) {
			t.Fatal("unexpected lifetime")
		}
		if i == 0 {
			if cert.VerifyHostname("127.0.0.1") != nil || cert.VerifyHostname("example.invalid") == nil || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				t.Fatal("server scope")
			}
		}
		if i == 1 {
			if cert.IsCA || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
				t.Fatal("client scope")
			}
		}
	}
}
func TestRejectRelativeKeyDirectory(t *testing.T) {
	if _, e := generate(".", time.Now()); e == nil {
		t.Fatal("relative directory accepted")
	}
}
