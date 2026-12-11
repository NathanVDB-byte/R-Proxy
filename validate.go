package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Tout ce qui vient de l'utilisateur passe par ce fichier avant de servir
// à construire un chemin, une configuration Nginx ou une commande.

const label = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`

var (
	// Au moins deux parties, et une extension qui commence par une lettre.
	domainRe = regexp.MustCompile(`^(` + label + `\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)
	// Nom d'hôte d'un backend : une seule partie est acceptée ("nas").
	hostRe  = regexp.MustCompile(`^(` + label + `\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	emailRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
)

// Spec décrit un reverse proxy.
type Spec struct {
	Domain  string   `json:"domain"`
	Aliases []string `json:"aliases,omitempty"`
	Host    string   `json:"host,omitempty"` // un seul backend
	Port    int      `json:"port,omitempty"`
	Pool    *Pool    `json:"pool,omitempty"`   // plusieurs backends
	Custom  bool     `json:"custom,omitempty"` // fichier modifié à la main
}

// Names renvoie le domaine principal suivi des alias.
func (s Spec) Names() []string {
	return append([]string{s.Domain}, s.Aliases...)
}

// Backend renvoie "hôte:port", avec des crochets autour d'une adresse IPv6.
func (s Spec) Backend() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

func cleanDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", fmt.Errorf("nom de domaine invalide : %q", raw)
	}
	return d, nil
}

func cleanHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" || addr.IsUnspecified() {
			return "", fmt.Errorf("adresse du backend refusée : %q", raw)
		}
		return addr.String(), nil
	}
	if len(h) > 253 || !hostRe.MatchString(h) {
		return "", fmt.Errorf("hôte du backend invalide : %q", raw)
	}
	return h, nil
}

func cleanEmail(raw string) (string, error) {
	e := strings.TrimSpace(raw)
	if e != "" && !emailRe.MatchString(e) {
		return "", fmt.Errorf("adresse e-mail invalide : %q", raw)
	}
	return e, nil
}

// NewSpec valide les valeurs saisies. aliases est une liste séparée par des
// virgules ; backends contient un ou plusieurs « hôte:port » (voir parseBackends).
func NewSpec(domain, aliases, backends string) (Spec, error) {
	var s Spec
	var err error

	if s.Domain, err = cleanDomain(domain); err != nil {
		return Spec{}, err
	}

	seen := map[string]bool{s.Domain: true}
	for _, a := range strings.Split(aliases, ",") {
		if strings.TrimSpace(a) == "" {
			continue
		}
		alias, err := cleanDomain(a)
		if err != nil {
			return Spec{}, err
		}
		if !seen[alias] {
			seen[alias] = true
			s.Aliases = append(s.Aliases, alias)
		}
	}

	servers, err := parseBackends(backends)
	if err != nil {
		return Spec{}, err
	}
	if len(servers) > 1 {
		s.Pool = &Pool{Servers: servers}
		return s, nil
	}
	if servers[0].Weight != 0 || servers[0].Backup {
		return Spec{}, errors.New("« poids » et « secours » ne servent qu'avec plusieurs backends")
	}
	s.Host, s.Port = servers[0].Host, servers[0].Port
	return s, nil
}
