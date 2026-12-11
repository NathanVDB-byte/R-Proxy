package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

// Modification d'un vhost existant : édition libre du fichier, retour à la
// version précédente, ou régénération depuis le modèle.

const (
	headerPrefix = "# Géré par rproxy"
	maxConfig    = 64 << 10
)

var (
	serverNameRe  = regexp.MustCompile(`(?m)(?:^|[;{}])\s*server_name\s+([^;{}]+);`)
	passRe        = regexp.MustCompile(`(?m)(?:^|[;{}])\s*(?:proxy|fastcgi|uwsgi|grpc|scgi)_pass\s+([^;{}]+);`)
	serverBlockRe = regexp.MustCompile(`(?m)(?:^|[;{}])\s*(server)\s*\{`)
	commentRe     = regexp.MustCompile(`(?m)(^|\s)#.*$`)
)

// directives renvoie les valeurs d'une directive, commentaires exclus.
func directives(config string, re *regexp.Regexp) []string {
	var values []string
	seen := map[string]bool{}
	for _, match := range re.FindAllStringSubmatch(commentRe.ReplaceAllString(config, "$1"), -1) {
		for _, v := range strings.Fields(match[1]) {
			if v != "_" && !seen[v] {
				seen[v] = true
				values = append(values, v)
			}
		}
	}
	return values
}

// body renvoie le fichier sans les deux lignes réservées à rproxy.
func body(config string) string {
	var lines []string
	for _, line := range strings.Split(config, "\n") {
		if !strings.HasPrefix(line, headerPrefix) && !strings.HasPrefix(line, metaPrefix) {
			lines = append(lines, line)
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n")) + "\n"
}

func version(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Config renvoie le contenu modifiable d'un vhost, et son empreinte.
func (m *Manager) Config(domain string) (Site, string, string, error) {
	site, err := m.existing(domain)
	if err != nil {
		return Site{}, "", "", err
	}
	content, err := os.ReadFile(m.confPath(site.Domain))
	if err != nil {
		return Site{}, "", "", err
	}
	return site, body(string(content)), version(content), nil
}

func (m *Manager) hasBackup(domain string) bool {
	return exists(m.confPath(domain) + ".bak")
}

// checkNames refuse un nom déjà servi par un autre vhost.
func (m *Manager) checkNames(domain string, names []string) error {
	sites, err := m.List()
	if err != nil {
		return err
	}
	used := map[string]string{}
	for _, site := range sites {
		if site.Domain == domain {
			continue
		}
		for _, n := range site.ServerNames {
			used[strings.ToLower(n)] = site.Domain
		}
	}
	for _, n := range names {
		if owner, ok := used[strings.ToLower(n)]; ok {
			return fmt.Errorf("%s est déjà utilisé par le vhost %s", n, owner)
		}
	}
	return nil
}

// added renvoie les noms que next sert et que previous ne servait pas.
func added(previous, next string) []string {
	old := map[string]bool{}
	for _, n := range directives(previous, serverNameRe) {
		old[n] = true
	}
	var names []string
	for _, n := range directives(next, serverNameRe) {
		if !old[n] {
			names = append(names, n)
		}
	}
	return names
}

// replace écrit un nouveau contenu, le teste et recharge Nginx. La version
// précédente reste disponible dans un fichier .bak. Le verrou doit être pris.
func (m *Manager) replace(site Site, previous, next []byte) error {
	if err := m.checkNames(site.Domain, added(string(previous), string(next))); err != nil {
		return err
	}
	conf, link := m.confPath(site.Domain), m.linkPath(site.Domain)
	if !site.Enabled && exists(link) {
		return fmt.Errorf("%s existe déjà et ne pointe pas vers ce vhost", link)
	}
	err := m.apply(
		func() error {
			if err := os.WriteFile(conf, next, 0o644); err != nil {
				return err
			}
			if site.Enabled {
				return nil
			}
			// Un vhost désactivé n'est pas lu par nginx -t : on l'active
			// le temps du test.
			if err := m.symlink(conf, link); err != nil {
				return err
			}
			if err := m.nginxTest(); err != nil {
				return err
			}
			return removeAll(link)
		},
		func() error {
			var errs []error
			if !site.Enabled {
				errs = append(errs, removeAll(link))
			}
			errs = append(errs, os.WriteFile(conf, previous, 0o644))
			return errors.Join(errs...)
		},
	)
	if err != nil {
		return err
	}
	return os.WriteFile(conf+".bak", previous, 0o644)
}

// SaveConfig remplace la configuration par un texte saisi à la main. seen est
// l'empreinte du fichier au moment où il a été ouvert.
//
// Une configuration Nginx permet d'agir en root : cette fonction ne doit être
// accessible qu'à l'administrateur de la machine.
func (m *Manager) SaveConfig(domain, text, seen string) error {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" {
		return errors.New("la configuration est vide")
	}
	if len(text) > maxConfig {
		return errors.New("la configuration est trop longue")
	}
	return m.locked(func() error {
		site, err := m.existing(domain)
		if err != nil {
			return err
		}
		previous, err := os.ReadFile(m.confPath(site.Domain))
		if err != nil {
			return err
		}
		if version(previous) != seen {
			return errors.New("le fichier a changé depuis son ouverture : copiez vos modifications puis rechargez la page")
		}
		spec := site.Spec
		spec.Custom = true
		head, err := header(spec)
		if err != nil {
			return err
		}
		return m.replace(site, previous, []byte(head+body(text)))
	})
}

// Restore remet la version précédente. L'appeler deux fois annule la
// restauration.
func (m *Manager) Restore(domain string) error {
	return m.locked(func() error {
		site, err := m.existing(domain)
		if err != nil {
			return err
		}
		backup, err := os.ReadFile(m.confPath(site.Domain) + ".bak")
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("aucune version précédente")
		}
		if err != nil {
			return err
		}
		previous, err := os.ReadFile(m.confPath(site.Domain))
		if err != nil {
			return err
		}
		return m.replace(site, previous, backup)
	})
}

// Reconfigure régénère le vhost depuis le modèle. Les ajouts manuels sont
// perdus. Si le vhost était en HTTPS, le certificat est réinstallé ; en cas
// d'échec, l'ancienne configuration est remise.
func (m *Manager) Reconfigure(s Spec) error {
	return m.locked(func() error {
		site, err := m.existing(s.Domain)
		if err != nil {
			return err
		}
		if err := regenerable(site); err != nil {
			return err
		}
		if site.HTTPS && !site.Enabled {
			return fmt.Errorf("activez %s avant de le régénérer, pour réinstaller son certificat", site.Domain)
		}
		previous, err := os.ReadFile(m.confPath(site.Domain))
		if err != nil {
			return err
		}
		next, err := render(s)
		if err != nil {
			return err
		}
		if err := m.replace(site, previous, []byte(next)); err != nil {
			return err
		}
		if !site.HTTPS {
			return nil
		}
		certErr := m.certbot(s.Domain, s.Names(), "")
		if certErr == nil {
			return nil
		}
		err = os.WriteFile(m.confPath(site.Domain), previous, 0o644)
		if err == nil {
			err = m.nginxTest()
		}
		if err == nil {
			err = m.reload()
		}
		if err != nil {
			return fmt.Errorf("%w\nATTENTION : le retour arrière a aussi échoué : %v", certErr, err)
		}
		return fmt.Errorf("%w\nL'ancienne configuration a été remise.", certErr)
	})
}

// regenerable dit si le vhost peut repartir du modèle sans perdre son backend.
func regenerable(site Site) error {
	if !site.Custom {
		return nil // jamais modifié à la main
	}
	if _, err := cleanDomain(site.Domain); err != nil {
		return errors.New("le fichier n'est pas nommé d'après un domaine")
	}
	if site.OwnUpstream || len(site.Upstreams) > 0 {
		return errors.New("ce vhost utilise un upstream")
	}
	if len(site.Targets) != 1 {
		return errors.New("ce vhost a plusieurs backends")
	}
	if _, _, ok := templateTarget(site.Targets[0]); !ok {
		return fmt.Errorf("le modèle ne sait pas reproduire %s", site.Targets[0])
	}
	return nil
}

// CanRegenerate est utilisé par la page de modification.
func (s Site) CanRegenerate() bool { return regenerable(s) == nil }
