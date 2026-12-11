package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Les fichiers de Nginx : leurs noms, les liens d'activation et les upstreams.
//
// Un vhost est désigné par son « nom » : le domaine pour un fichier
// <domaine>.conf, sinon le nom complet du fichier.

// Pas de « / » ni de point en tête : un nom ne peut pas sortir du dossier.
var fileRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,200}$`)

// Copies de sauvegarde, qui ne sont pas des vhosts.
var ignoredSuffixes = []string{".bak", ".orig", ".old", ".save", ".swp", ".dpkg-dist", ".dpkg-old", ".dpkg-new"}

func validName(name string) bool {
	if !fileRe.MatchString(name) {
		return false
	}
	for _, s := range ignoredSuffixes {
		if strings.HasSuffix(name, s) {
			return false
		}
	}
	return true
}

// fileFor renvoie le nom de fichier d'un vhost.
func (m *Manager) fileFor(name string) string {
	if exists(filepath.Join(m.Available, name)) {
		return name
	}
	return name + ".conf"
}

// nameFor est l'inverse de fileFor.
func (m *Manager) nameFor(file string) string {
	if base, ok := strings.CutSuffix(file, ".conf"); ok {
		if d, err := cleanDomain(base); err == nil && d == base && !exists(filepath.Join(m.Available, base)) {
			return base
		}
	}
	return file
}

// files renvoie les noms de fichiers d'un dossier, triés.
func files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && validName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// linkTarget renvoie la cible d'un lien, ou "" si path n'est pas un lien.
func (m *Manager) linkTarget(path string) string {
	target, err := m.readlink(path)
	if err != nil {
		return ""
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return filepath.Clean(target)
}

// linksTo renvoie les liens de sites-enabled qui pointent vers conf, quel que
// soit leur nom.
func (m *Manager) linksTo(conf string) []string {
	entries, err := os.ReadDir(m.Enabled)
	if err != nil {
		return nil
	}
	var links []string
	for _, e := range entries {
		path := filepath.Join(m.Enabled, e.Name())
		if m.linkTarget(path) == filepath.Clean(conf) {
			links = append(links, path)
		}
	}
	return links
}

// Upstream est un bloc upstream et les serveurs qu'il contient.
type Upstream struct {
	Name    string
	File    string
	Servers []string
}

var upstreamRe = regexp.MustCompile(`(?m)(?:^|[;{}])\s*upstream\s+([^\s{};]+)\s*\{([^{}]*)\}`)

func parseUpstreams(config, file string) []Upstream {
	var found []Upstream
	for _, match := range upstreamRe.FindAllStringSubmatch(commentRe.ReplaceAllString(config, "$1"), -1) {
		u := Upstream{Name: match[1], File: file}
		for _, directive := range strings.Split(match[2], ";") {
			fields := strings.Fields(directive)
			if len(fields) >= 2 && fields[0] == "server" {
				u.Servers = append(u.Servers, strings.Join(fields[1:], " "))
			}
		}
		found = append(found, u)
	}
	return found
}

// Upstreams renvoie tous les upstreams déclarés dans la configuration.
func (m *Manager) Upstreams() []Upstream {
	paths := []string{m.MainConf}
	for _, dir := range []string{m.ConfD, m.Available, m.Enabled} {
		names, _ := files(dir)
		for _, n := range names {
			path := filepath.Join(dir, n)
			// Les liens de sites-enabled ont déjà été lus dans sites-available.
			if dir != m.Enabled || m.linkTarget(path) == "" {
				paths = append(paths, path)
			}
		}
	}
	var all []Upstream
	for _, path := range paths {
		if content, err := os.ReadFile(path); err == nil {
			all = append(all, parseUpstreams(string(content), path)...)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	return all
}

// usedUpstreams renvoie les upstreams vers lesquels pointent les targets.
func usedUpstreams(targets []string, all []Upstream) []Upstream {
	var used []Upstream
	seen := map[string]bool{}
	for _, t := range targets {
		if _, rest, ok := strings.Cut(t, "://"); ok {
			t = rest
		}
		host, _, _ := strings.Cut(t, "/")
		host, _, _ = strings.Cut(host, ":")
		for _, u := range all {
			key := fmt.Sprintf("%s\x00%s", u.Name, u.File)
			if u.Name == host && !seen[key] {
				seen[key] = true
				used = append(used, u)
			}
		}
	}
	return used
}
