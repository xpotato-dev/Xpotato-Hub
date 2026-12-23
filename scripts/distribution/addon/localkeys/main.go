package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const days = 30

type pair struct {
	key, cert   []byte
	fingerprint string
}

func newPair(server bool, now time.Time) (pair, error) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return pair{}, e
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, e := rand.Int(rand.Reader, limit)
	if e != nil {
		return pair{}, e
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	common := "Xpotato Hub local cooperative client"
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	t := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(days * 24 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage}
	if server {
		common = "Xpotato Hub local cooperative loopback"
		t.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		// This explicit local CA file is used only for this self-signed server by
		// the existing Runner config. It is never installed into system trust.
		t.IsCA = true
		t.MaxPathLenZero = true
		t.KeyUsage |= x509.KeyUsageCertSign
	}
	t.Subject = pkix.Name{CommonName: common}
	der, e := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if e != nil {
		return pair{}, e
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		return pair{}, e
	}
	if e = c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); e != nil {
		return pair{}, e
	}
	if server {
		if e = c.VerifyHostname("127.0.0.1"); e != nil {
			return pair{}, e
		}
	}
	key, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return pair{}, e
	}
	h := sha256.Sum256(der)
	raw := strings.ToUpper(hex.EncodeToString(h[:]))
	var groups []string
	for i := 0; i < len(raw); i += 2 {
		groups = append(groups, raw[i:i+2])
	}
	return pair{pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), strings.Join(groups, ":")}, nil
}
func writeNew(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return privateFile(path)
}
func generate(root string, now time.Time) (map[string]any, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("absolute root required")
	}
	p, e := filepath.EvalSymlinks(root)
	if e != nil || p != root {
		return nil, errors.New("noncanonical root")
	}
	if e = privateDirectory(root); e != nil {
		return nil, e
	}
	items, e := os.ReadDir(root)
	if e != nil || len(items) != 0 {
		return nil, errors.New("new empty private key directory required")
	}
	s, e := newPair(true, now)
	if e != nil {
		return nil, e
	}
	c, e := newPair(false, now)
	if e != nil {
		return nil, e
	}
	if s.fingerprint == c.fingerprint {
		return nil, errors.New("separate keys required")
	}
	for _, v := range []struct {
		name string
		data []byte
	}{{"server.key", s.key}, {"server.pem", s.cert}, {"client.key", c.key}, {"client.pem", c.cert}} {
		if e = privateDirectory(root); e != nil {
			return nil, e
		}
		if e = writeNew(filepath.Join(root, v.name), v.data); e != nil {
			return nil, e
		}
	}
	return map[string]any{"state": "generated", "clientFingerprint": c.fingerprint, "serverFingerprint": s.fingerprint, "expiresAt": now.Add(days*24*time.Hour).UnixMilli() / 1000 * 1000}, nil
}
func main() {
	if len(os.Args) != 2 {
		os.Exit(3)
	}
	now := time.Now().UTC().Truncate(time.Second)
	v, e := generate(os.Args[1], now)
	if e != nil {
		json.NewEncoder(os.Stdout).Encode(map[string]string{"state": "hold", "reason": "new-private-key-directory-required"})
		os.Exit(3)
	}
	json.NewEncoder(os.Stdout).Encode(v)
}
