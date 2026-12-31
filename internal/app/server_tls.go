package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// loadServerCert is the hy2 server's certificate: the files the setting
// names or, with none set, one this node signed itself. That one is kept
// (<data>/server-self.pem): access links, contacts and shared links hold its
// fingerprint, which a new one at each start would make void.
func (a *App) loadServerCert(sc *ServerConfig) (tls.Certificate, error) {
	if sc.TLSCert != "" && sc.TLSKey != "" {
		return tls.LoadX509KeyPair(sc.TLSCert, sc.TLSKey)
	}
	path := a.selfCertPath()
	if path != "" {
		c, err := tls.LoadX509KeyPair(path, path)
		if err == nil && c.Leaf != nil && time.Now().Before(c.Leaf.NotAfter) {
			return c, nil
		}
		if err != nil && !os.IsNotExist(err) {
			log.Printf("[server] %s: %v", path, err)
		}
	}
	log.Printf("[server] generating a self-signed certificate")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now(),
		NotAfter:    time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if path != "" {
		raw, err := x509.MarshalECPrivateKey(key)
		if err == nil {
			tmp := path + ".tmp"
			b := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})...)
			if err = writeSynced(tmp, b); err == nil {
				err = os.Rename(tmp, path)
			}
		}
		if err != nil {
			log.Printf("[server] the certificate is not kept, the next start makes another: %v", err)
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (a *App) selfCertPath() string {
	if a.dataDir == "" {
		return ""
	}
	return filepath.Join(a.dataDir, "server-self.pem")
}

// ServerTLSPaths turns the hy2 server's certificate setting into file
// paths. It accepts a TLS store ID ("default") as well as a path. A path
// that does not exist but names a store certificate resolves to the store's
// files: UIs before 1.4.2 wrote /data/tls/<id>.crt whatever the data
// directory was, which broke installs outside Docker.
func (a *App) ServerTLSPaths(cert, key string) (string, string) {
	if cert == "" || a.tls == nil {
		return cert, key
	}
	id := ""
	if !strings.ContainsRune(cert, '/') {
		id = strings.TrimSuffix(cert, ".crt")
	} else if _, err := os.Stat(cert); err != nil {
		id = strings.TrimSuffix(filepath.Base(cert), ".crt")
	}
	if id == "" {
		return cert, key
	}
	if _, err := os.Stat(a.tls.CertPath(id)); err != nil {
		return cert, key
	}
	return a.tls.CertPath(id), a.tls.KeyPath(id)
}

// fixServerTLSPaths rewrites a stored server certificate path that points
// nowhere but names a store certificate (see ServerTLSPaths).
func (a *App) fixServerTLSPaths() {
	cfg := a.store.Get()
	if cfg.Server == nil {
		return
	}
	c, k := a.ServerTLSPaths(cfg.Server.TLSCert, cfg.Server.TLSKey)
	if c == cfg.Server.TLSCert && k == cfg.Server.TLSKey {
		return
	}
	log.Printf("[server] certificate %s → %s", cfg.Server.TLSCert, c)
	a.store.Update(func(cf *Config) {
		if cf.Server != nil {
			cf.Server.TLSCert, cf.Server.TLSKey = c, k
		}
	})
}
