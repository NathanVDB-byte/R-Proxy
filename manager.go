package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const metaPrefix = "# rproxy: "

// Manager gère les vhosts créés ou importés par rproxy. Il ne touche jamais à
// un fichier qui ne porte pas sa marque.
type Manager struct {
	Available   string
	Enabled     string
	ConfD       string
	MainConf    string
	LetsEncrypt string
	LockFile    string

	run      func(name string, args ...string) (string, error)
	symlink  func(target, link string) error
	readlink func(link string) (string, error)

	mu sync.Mutex
}

// Site est un vhost tel qu'il existe sur le disque.
type Site struct {
	Spec
	Enabled     bool
	HTTPS       bool
	ServerNames []string // lus dans le fichier
	Targets     []string // valeurs de proxy_pass, fastcgi_pass, etc.
	Upstreams   []Upstream
	Links       []string // liens de sites-enabled
	OwnUpstream bool     // le fichier déclare lui-même un upstream
}

// NewManager renvoie le gestionnaire configuré pour Debian.
func NewManager() *Manager {
	return &Manager{
		Available:   "/etc/nginx/sites-available",
		Enabled:     "/etc/nginx/sites-enabled",
		ConfD:       "/etc/nginx/conf.d",
		MainConf:    "/etc/nginx/nginx.conf",
		LetsEncrypt: "/etc/letsencrypt",
		LockFile:    "/run/rproxy.lock",
		run:         runCommand,
		symlink:     os.Symlink,
		readlink:    os.Readlink,
	}
}

// runCommand lance un programme directement, sans shell.
func runCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// locked empêche deux modifications simultanées (ligne de commande et web).
func (m *Manager) locked(fn func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	unlock, err := lockFile(m.LockFile)
	if err != nil {
		return fmt.Errorf("verrou %s : %w", m.LockFile, err)
	}
	defer unlock()
	return fn()
}

func (m *Manager) confPath(domain string) string {
	return filepath.Join(m.Available, m.fileFor(domain))
}

func (m *Manager) linkPath(domain string) string {
	return filepath.Join(m.Enabled, m.fileFor(domain))
}

func (m *Manager) nginxTest() error {
	if out, err := m.run("nginx", "-t"); err != nil {
		return fmt.Errorf("nginx -t a échoué :\n%s", out)
	}
	return nil
}

func (m *Manager) reload() error {
	if out, err := m.run("systemctl", "reload", "nginx"); err != nil {
		return fmt.Errorf("rechargement de Nginx impossible :\n%s", out)
	}
	return nil
}

// apply applique un changement, le teste et recharge Nginx. En cas d'échec,
// undo remet les fichiers dans leur état précédent.
func (m *Manager) apply(change, undo func() error) error {
	if err := m.nginxTest(); err != nil {
		return fmt.Errorf("la configuration actuelle est déjà invalide, rien n'a été modifié.\n%w", err)
	}
	err := change()
	if err == nil {
		err = m.nginxTest()
	}
	if err == nil {
		err = m.reload()
	}
	if err == nil {
		return nil
	}
	if undoErr := undo(); undoErr != nil {
		return fmt.Errorf("%w\nATTENTION : le retour arrière a aussi échoué : %v", err, undoErr)
	}
	return fmt.Errorf("%w\nLes changements ont été annulés.", err)
}

// header renvoie les deux lignes qui marquent un fichier géré par rproxy.
func header(s Spec) (string, error) {
	meta, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return headerPrefix + ". Ne pas modifier la ligne suivante.\n" + metaPrefix + string(meta) + "\n", nil
}

func render(s Spec) (string, error) {
	head, err := header(s)
	if err != nil {
		return "", err
	}
	blocks, target, connection := s.proxy()
	return fmt.Sprintf(`%s%sserver {
    listen 80;
    listen [::]:80;
    server_name %s;

    location / {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection %s;
    }
}
`, head, blocks, strings.Join(s.Names(), " "), target, connection), nil
}

// load lit un vhost. L'erreur est fs.ErrNotExist s'il n'existe pas.
func (m *Manager) load(name string, all []Upstream) (Site, error) {
	conf := m.confPath(name)
	content, err := os.ReadFile(conf)
	if err != nil {
		return Site{}, err
	}
	text := string(content)
	var site Site
	found := false
	for _, line := range strings.Split(text, "\n") {
		if raw, ok := strings.CutPrefix(line, metaPrefix); ok {
			if err := json.Unmarshal([]byte(raw), &site.Spec); err != nil {
				return Site{}, fmt.Errorf("%s : ligne rproxy illisible", name)
			}
			found = true
			break
		}
	}
	if !found || site.Domain != name {
		return Site{}, fmt.Errorf("%s : ce fichier n'est pas géré par rproxy, il n'est pas modifié", name)
	}
	site.HTTPS = strings.Contains(text, "ssl_certificate ")
	site.ServerNames = directives(text, serverNameRe)
	site.Targets = directives(text, passRe)
	site.Upstreams = usedUpstreams(site.Targets, all)
	site.OwnUpstream = len(parseUpstreams(text, conf)) > 0
	site.Links = m.linksTo(conf)
	site.Enabled = len(site.Links) > 0
	return site, nil
}

// existing valide le nom puis charge le vhost.
func (m *Manager) existing(name string) (Site, error) {
	name = strings.TrimSpace(name)
	if !validName(name) {
		return Site{}, fmt.Errorf("nom de vhost invalide : %q", name)
	}
	site, err := m.load(name, m.Upstreams())
	if errors.Is(err, fs.ErrNotExist) {
		return Site{}, fmt.Errorf("aucun vhost nommé %s", name)
	}
	return site, err
}

// List renvoie les vhosts gérés par rproxy, triés par nom.
func (m *Manager) List() ([]Site, error) {
	names, err := files(m.Available)
	if err != nil {
		return nil, err
	}
	all := m.Upstreams()
	var sites []Site
	for _, f := range names {
		if site, err := m.load(m.nameFor(f), all); err == nil {
			sites = append(sites, site)
		}
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Domain < sites[j].Domain })
	return sites, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// Add crée et active un vhost HTTP.
func (m *Manager) Add(s Spec) error {
	return m.locked(func() error {
		conf, link := m.confPath(s.Domain), m.linkPath(s.Domain)
		if exists(conf) || exists(link) {
			return fmt.Errorf("%s existe déjà", s.Domain)
		}
		if err := m.checkNames(s.Domain, s.Names()); err != nil {
			return err
		}
		if err := removeAll(conf + ".bak"); err != nil {
			return err
		}
		content, err := render(s)
		if err != nil {
			return err
		}
		return m.apply(
			func() error {
				if err := os.WriteFile(conf, []byte(content), 0o644); err != nil {
					return err
				}
				return m.symlink(conf, link)
			},
			func() error { return removeAll(link, conf) },
		)
	})
}

func removeAll(paths ...string) error {
	var errs []error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Enable active un vhost désactivé.
func (m *Manager) Enable(domain string) error {
	return m.locked(func() error {
		site, err := m.existing(domain)
		if err != nil {
			return err
		}
		if site.Enabled {
			return nil
		}
		conf, link := m.confPath(site.Domain), m.linkPath(site.Domain)
		if exists(link) {
			return fmt.Errorf("%s existe déjà et ne pointe pas vers ce vhost", link)
		}
		return m.apply(
			func() error { return m.symlink(conf, link) },
			func() error { return removeAll(link) },
		)
	})
}

// relink recrée les liens retirés.
func (m *Manager) relink(conf string, links []string) error {
	var errs []error
	for _, link := range links {
		if !exists(link) {
			errs = append(errs, m.symlink(conf, link))
		}
	}
	return errors.Join(errs...)
}

// Disable désactive un vhost sans supprimer sa configuration.
func (m *Manager) Disable(domain string) error {
	return m.locked(func() error {
		site, err := m.existing(domain)
		if err != nil {
			return err
		}
		if !site.Enabled {
			return nil
		}
		conf := m.confPath(site.Domain)
		return m.apply(
			func() error { return removeAll(site.Links...) },
			func() error { return m.relink(conf, site.Links) },
		)
	})
}

// Remove supprime un vhost. Un éventuel certificat est conservé.
func (m *Manager) Remove(domain string) error {
	return m.locked(func() error {
		site, err := m.existing(domain)
		if err != nil {
			return err
		}
		conf := m.confPath(site.Domain)
		backup, err := os.ReadFile(conf)
		if err != nil {
			return err
		}
		err = m.apply(
			func() error { return removeAll(append(site.Links, conf)...) },
			func() error {
				if err := os.WriteFile(conf, backup, 0o644); err != nil {
					return err
				}
				return m.relink(conf, site.Links)
			},
		)
		if err != nil {
			return err
		}
		return removeAll(conf + ".bak")
	})
}

// HTTPS demande un certificat Let's Encrypt et laisse Certbot configurer Nginx.
func (m *Manager) HTTPS(domain, email string) error {
	return m.locked(func() error {
		site, err := m.existing(domain)
		if err != nil {
			return err
		}
		if !site.Enabled {
			return fmt.Errorf("activez %s avant de demander un certificat", site.Domain)
		}
		if email, err = cleanEmail(email); err != nil {
			return err
		}
		return m.certbot(site.Domain, site.ServerNames, email)
	})
}

// certbot installe un certificat couvrant les noms du vhost.
func (m *Manager) certbot(domain string, names []string, email string) error {
	if _, err := cleanDomain(domain); err != nil {
		domain = ""
		for _, n := range names {
			if d, err := cleanDomain(n); err == nil {
				domain = d
				break
			}
		}
		if domain == "" {
			return errors.New("aucun nom de domaine dans server_name : certificat impossible")
		}
	}
	args := []string{"--nginx", "--non-interactive", "--agree-tos", "--redirect",
		"--keep-until-expiring", "--renew-with-new-domains", "--cert-name", domain}
	if email == "" {
		args = append(args, "--register-unsafely-without-email")
	} else {
		args = append(args, "--email", email)
	}
	for _, n := range names {
		// Les jokers et expressions régulières ne sont pas pris en charge.
		if d, err := cleanDomain(n); err == nil {
			args = append(args, "-d", d)
		}
	}
	if out, err := m.run("certbot", args...); err != nil {
		return fmt.Errorf("certbot a échoué :\n%s", out)
	}
	if err := m.nginxTest(); err != nil {
		return err
	}
	return m.reload()
}
