package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUpstreamGeneration(t *testing.T) {
	m := testManager(t, nil)
	s, err := NewSpec("app.example.fr", "", "10.0.0.1:80 poids=3\r\n10.0.0.2:80\r\n10.0.0.3:80 secours")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPool(PoolForm{Method: "least_conn", MaxFails: "0", FailTimeout: "30", Keepalive: "16"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(s); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(m.confPath("app.example.fr"))
	for _, want := range []string{
		"upstream rp_app.example.fr {\n    least_conn;\n    server 10.0.0.1:80 weight=3 max_fails=0 fail_timeout=30s;",
		"server 10.0.0.3:80 max_fails=0 fail_timeout=30s backup;\n    keepalive 16;",
		"proxy_pass http://rp_app.example.fr;",
		"map $http_upgrade $rp_conn_",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q absent de :\n%s", want, b)
		}
	}
	site, _ := m.existing("app.example.fr")
	if !site.CanRegenerate() || len(site.Upstreams) != 1 || site.Form().Backends != "10.0.0.1:80 poids=3\n10.0.0.2:80\n10.0.0.3:80 secours" {
		t.Fatalf("relecture : %+v", site.Form())
	}
	one, _ := NewSpec("app.example.fr", "", "10.0.0.9:80")
	if err := m.Reconfigure(one); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(m.confPath("app.example.fr")); strings.Contains(string(b), "upstream") {
		t.Error("upstream conservé avec un seul backend")
	}

	for _, bad := range []string{"", "a:80,a:80", "a:80 poids=0,b:80", "a:80; evil,b:80", "a:80 down,b:80", "a:80 secours"} {
		if _, err := NewSpec("b.example.fr", "", bad); err == nil {
			t.Errorf("accepté à tort : %q", bad)
		}
	}
	for _, f := range []PoolForm{{Method: "evil;"}, {Method: "ip_hash"}, {Keepalive: "1; evil"}} {
		s, _ := NewSpec("b.example.fr", "", "a:80,b:80 secours")
		if s.SetPool(f) == nil {
			t.Errorf("option acceptée à tort : %+v", f)
		}
	}
	if one.SetPool(PoolForm{Method: "least_conn"}) == nil {
		t.Error("option d'upstream acceptée avec un seul backend")
	}
}

func fakeCert(t *testing.T, m *Manager, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.LetsEncrypt, "live", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCertificates(t *testing.T) {
	var deleted []string
	dumpFails := false
	m := testManager(t, func(name string, args []string) bool {
		if name == "certbot" {
			deleted = append(deleted, strings.Join(args, " "))
		}
		return dumpFails && slices.Equal(args, []string{"-T"})
	})
	for _, n := range []string{"used.example.fr", "off.example.fr", "free.example.fr"} {
		fakeCert(t, m, n)
	}
	// Cité par un vhost activé ou non : dans les deux cas, utilisé.
	for _, n := range []string{"used.example.fr", "off.example.fr"} {
		conf := "server { ssl_certificate /etc/letsencrypt/live/" + n + "/fullchain.pem; }\n"
		if err := os.WriteFile(filepath.Join(m.Available, n+".conf"), []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	certs, incomplete, err := m.Certificates()
	if err != nil || incomplete != nil || len(certs) != 3 || len(certs[0].UsedBy) != 0 || certs[0].Domains[0] != "free.example.fr" {
		t.Fatalf("liste : %+v %v %v", certs, incomplete, err)
	}
	for _, bad := range []string{"used.example.fr", "off.example.fr", "absent", "--all"} {
		if m.DeleteCertificate(bad) == nil {
			t.Errorf("suppression acceptée à tort : %s", bad)
		}
	}
	dumpFails = true
	if m.DeleteCertificate("free.example.fr") == nil || len(deleted) != 0 {
		t.Fatal("suppression sans vérification complète")
	}
	dumpFails = false
	if err := m.DeleteCertificate("free.example.fr"); err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0] != "delete --cert-name free.example.fr --non-interactive" {
		t.Errorf("commande : %q", deleted)
	}
}
