package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Reprise des vhosts créés avant rproxy. Seules deux lignes de commentaire sont
// ajoutées en tête du fichier : la configuration Nginx ne change pas.

// Candidate est un vhost que rproxy peut reprendre.
type Candidate struct {
	Spec
	File      string
	InEnabled bool // fichier ordinaire de sites-enabled, à déplacer
	Targets   []string
	Upstreams []Upstream
}

// Blocked est un fichier non géré qui ne peut pas être repris.
type Blocked struct {
	File   string
	Reason string
}

// templateTarget renvoie l'hôte et le port d'une cible que le modèle sait
// reproduire à l'identique.
func templateTarget(target string) (string, int, bool) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.Path != "" || u.RawQuery != "" {
		return "", 0, false
	}
	host, err := cleanHost(u.Hostname())
	if err != nil {
		return "", 0, false
	}
	port := 80
	if u.Port() != "" {
		if port, err = strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
			return "", 0, false
		}
	}
	return host, port, true
}

// candidate analyse le contenu d'un fichier non géré.
func candidate(name string, content string, all []Upstream) (Candidate, error) {
	if strings.Contains(content, metaPrefix) {
		return Candidate{}, errors.New("contient déjà une ligne rproxy qui ne correspond pas à ce nom de fichier")
	}
	if len(directives(content, serverBlockRe)) == 0 {
		return Candidate{}, errors.New("aucun bloc server (fichier d'upstreams ou de réglages)")
	}
	targets := directives(content, passRe)
	if len(targets) == 0 {
		return Candidate{}, errors.New("aucun proxy_pass ni équivalent : site statique ou redirection")
	}
	c := Candidate{Spec: Spec{Domain: name, Custom: true}, Targets: targets, Upstreams: usedUpstreams(targets, all)}
	for _, n := range directives(content, serverNameRe) {
		if d, err := cleanDomain(n); err == nil && d != name {
			c.Aliases = append(c.Aliases, d)
		}
	}
	if len(c.Upstreams) == 0 {
		if host, port, ok := templateTarget(targets[0]); ok {
			c.Host, c.Port = host, port
		}
	}
	return c, nil
}

// Unmanaged renvoie les vhosts qui peuvent être importés, et les fichiers qui
// ne le peuvent pas.
func (m *Manager) Unmanaged() ([]Candidate, []Blocked, error) {
	all := m.Upstreams()
	var found []Candidate
	var blocked []Blocked

	add := func(path, name, file string, inEnabled bool) {
		content, err := os.ReadFile(path)
		if err != nil {
			blocked = append(blocked, Blocked{path, "illisible : " + err.Error()})
			return
		}
		c, err := candidate(name, string(content), all)
		if err != nil {
			blocked = append(blocked, Blocked{path, err.Error()})
			return
		}
		c.File, c.InEnabled = file, inEnabled
		found = append(found, c)
	}

	// Fichiers posés directement dans sites-enabled.
	enabled, err := files(m.Enabled)
	if err != nil {
		return nil, nil, err
	}
	shadowed := map[string]bool{}
	for _, file := range enabled {
		path := filepath.Join(m.Enabled, file)
		if m.linkTarget(path) != "" {
			continue
		}
		if exists(filepath.Join(m.Available, file)) {
			shadowed[file] = true
			blocked = append(blocked, Blocked{path, "fichier distinct de celui de sites-available, et c'est lui que Nginx utilise : gardez une seule des deux versions"})
			continue
		}
		name := file
		if base, ok := strings.CutSuffix(file, ".conf"); ok {
			if d, err := cleanDomain(base); err == nil && d == base && !exists(filepath.Join(m.Available, base)) {
				name = base
			}
		}
		add(path, name, file, true)
	}

	available, err := files(m.Available)
	if err != nil {
		return nil, nil, err
	}
	for _, file := range available {
		name := m.nameFor(file)
		if _, err := m.load(name, nil); err == nil || shadowed[file] {
			continue // déjà géré, ou signalé plus haut
		}
		add(filepath.Join(m.Available, file), name, file, false)
	}

	sort.Slice(found, func(i, j int) bool { return found[i].Domain < found[j].Domain })
	return found, blocked, nil
}

// Import prend en charge un vhost existant. Le fichier d'origine est copié dans
// <fichier>.orig, que rproxy ne modifie ni ne supprime ensuite.
func (m *Manager) Import(name string) error {
	name = strings.TrimSpace(name)
	if !validName(name) {
		return fmt.Errorf("nom invalide : %q", name)
	}
	return m.locked(func() error {
		found, blocked, err := m.Unmanaged()
		if err != nil {
			return err
		}
		for _, c := range found {
			if c.Domain == name || c.File == name {
				return m.take(c)
			}
		}
		for _, b := range blocked {
			if f := filepath.Base(b.File); f == name || f == name+".conf" {
				return fmt.Errorf("%s : %s", b.File, b.Reason)
			}
		}
		if _, err := m.load(name, nil); err == nil {
			return fmt.Errorf("%s est déjà géré par rproxy", name)
		}
		return fmt.Errorf("aucun fichier à importer nommé %s", name)
	})
}

func (m *Manager) take(c Candidate) error {
	conf := filepath.Join(m.Available, c.File)
	source := conf
	if c.InEnabled {
		source = filepath.Join(m.Enabled, c.File)
	}
	content, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	head, err := header(c.Spec)
	if err != nil {
		return err
	}
	next := append([]byte(head), content...)

	if !exists(conf + ".orig") {
		if err := os.WriteFile(conf+".orig", content, 0o644); err != nil {
			return err
		}
	}
	// Un ancien .bak ne correspond pas à une version gérée par rproxy.
	if err := removeAll(conf + ".bak"); err != nil {
		return err
	}
	if !c.InEnabled {
		return os.WriteFile(conf, next, 0o644)
	}
	// Le fichier passe dans sites-available et un lien prend sa place.
	return m.apply(
		func() error {
			if err := os.WriteFile(conf, next, 0o644); err != nil {
				return err
			}
			if err := os.Remove(source); err != nil {
				return err
			}
			return m.symlink(conf, source)
		},
		func() error {
			return errors.Join(removeAll(source, conf), os.WriteFile(source, content, 0o644))
		},
	)
}
