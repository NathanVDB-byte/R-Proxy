package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Certificats Let's Encrypt : liste et suppression de ceux que Nginx n'utilise
// plus.

// Certificate est un certificat géré par Certbot.
type Certificate struct {
	Name    string
	Domains []string
	Expires time.Time
	UsedBy  []string // fichiers Nginx qui le référencent
	Problem string   // certificat illisible
}

// Expiry et Expired servent à l'affichage.
func (c Certificate) Expiry() string {
	if c.Expires.IsZero() {
		return "inconnue"
	}
	return c.Expires.Format("02/01/2006")
}

func (c Certificate) Expired() bool {
	return !c.Expires.IsZero() && time.Now().After(c.Expires)
}

var certRefRe = regexp.MustCompile(`(?:live|archive)/([A-Za-z0-9._-]+)/`)

// references associe à chaque certificat les fichiers Nginx qui le citent,
// vhosts désactivés compris. L'erreur signale que la recherche est incomplète.
func (m *Manager) references() (map[string][]string, error) {
	refs := map[string][]string{}
	scan := func(file, config string) {
		for _, match := range certRefRe.FindAllStringSubmatch(commentRe.ReplaceAllString(config, "$1"), -1) {
			file := filepath.Base(file)
			if !slices.Contains(refs[match[1]], file) {
				refs[match[1]] = append(refs[match[1]], file)
			}
		}
	}

	paths := []string{m.MainConf}
	for _, dir := range []string{m.ConfD, m.Available, m.Enabled} {
		names, err := files(dir)
		if err != nil {
			return refs, err
		}
		for _, n := range names {
			paths = append(paths, filepath.Join(dir, n))
		}
	}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return refs, err
		}
		scan(path, string(content))
	}

	// nginx -T ajoute les fichiers inclus depuis d'autres dossiers.
	out, err := m.run("nginx", "-T")
	if err != nil {
		return refs, fmt.Errorf("nginx -T a échoué :\n%s", out)
	}
	file, start := "nginx", 0
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if name, ok := strings.CutPrefix(line, "# configuration file "); ok {
			scan(file, strings.Join(lines[start:i], "\n"))
			file, start = strings.TrimSuffix(name, ":"), i+1
		}
	}
	scan(file, strings.Join(lines[start:], "\n"))
	return refs, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("format PEM attendu")
	}
	return x509.ParseCertificate(block.Bytes)
}

// Certificates liste les certificats de Certbot. L'erreur de la recherche des
// références est renvoyée à part, avec la liste.
func (m *Manager) Certificates() (certs []Certificate, incomplete error, err error) {
	live := filepath.Join(m.LetsEncrypt, "live")
	entries, err := os.ReadDir(live)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	refs, incomplete := m.references()
	for _, e := range entries {
		if !e.IsDir() || !fileRe.MatchString(e.Name()) {
			continue
		}
		c := Certificate{Name: e.Name(), UsedBy: refs[e.Name()]}
		if cert, err := readCertificate(filepath.Join(live, e.Name(), "cert.pem")); err != nil {
			c.Problem = err.Error()
		} else {
			c.Domains, c.Expires = cert.DNSNames, cert.NotAfter
		}
		certs = append(certs, c)
	}
	return certs, incomplete, nil
}

// DeleteCertificate supprime un certificat que Nginx n'utilise pas. Supprimer un
// certificat utilisé empêcherait Nginx de démarrer.
func (m *Manager) DeleteCertificate(name string) error {
	return m.locked(func() error {
		certs, incomplete, err := m.Certificates()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(certs, func(c Certificate) bool { return c.Name == name })
		if i < 0 {
			return fmt.Errorf("aucun certificat nommé %q", name)
		}
		if incomplete != nil {
			return fmt.Errorf("impossible de vérifier que ce certificat est inutilisé, rien n'a été supprimé.\n%w", incomplete)
		}
		if used := certs[i].UsedBy; len(used) > 0 {
			return fmt.Errorf("%s est utilisé par : %s", name, strings.Join(used, ", "))
		}
		if out, err := m.run("certbot", "delete", "--cert-name", name, "--non-interactive"); err != nil {
			return fmt.Errorf("certbot a échoué :\n%s", out)
		}
		return m.nginxTest()
	})
}
