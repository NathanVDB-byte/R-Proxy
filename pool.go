package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Plusieurs backends : rproxy génère un bloc upstream.

// Server est un backend d'un upstream.
type Server struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Weight int    `json:"weight,omitempty"`
	Backup bool   `json:"backup,omitempty"`
}

func (s Server) address() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

// Pool regroupe les backends et les options de l'upstream.
type Pool struct {
	Servers     []Server `json:"servers"`
	Method      string   `json:"method,omitempty"`       // "", least_conn ou ip_hash
	MaxFails    *int     `json:"max_fails,omitempty"`    // nil : réglage de Nginx
	FailTimeout int      `json:"fail_timeout,omitempty"` // en secondes, 0 : réglage de Nginx
	Keepalive   int      `json:"keepalive,omitempty"`    // connexions gardées ouvertes
}

// parseBackends lit un backend par ligne (ou séparés par des virgules), sous la
// forme « hôte:port [poids=N] [secours] ».
func parseBackends(text string) ([]Server, error) {
	var servers []Server
	seen := map[string]bool{}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == ',' }) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		host, port, err := net.SplitHostPort(fields[0])
		if err != nil {
			return nil, fmt.Errorf("backend attendu sous la forme hôte:port : %q", fields[0])
		}
		var s Server
		if s.Host, err = cleanHost(host); err != nil {
			return nil, err
		}
		if s.Port, err = number("port", port, 1, 65535); err != nil {
			return nil, err
		}
		for _, option := range fields[1:] {
			key, value, _ := strings.Cut(strings.ToLower(option), "=")
			switch {
			case key == "secours" || key == "backup":
				s.Backup = true
			case key == "poids" || key == "weight":
				if s.Weight, err = number("poids", value, 1, 100); err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("option de backend inconnue : %q", option)
			}
		}
		if seen[s.address()] {
			return nil, fmt.Errorf("backend en double : %s", s.address())
		}
		seen[s.address()] = true
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		return nil, errors.New("indiquez au moins un backend, sous la forme hôte:port")
	}
	return servers, nil
}

func number(what, raw string, min, max int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s invalide : %q (de %d à %d)", what, raw, min, max)
	}
	return n, nil
}

// PoolForm contient les options telles que saisies. Vide : réglage de Nginx.
type PoolForm struct {
	Backends, Method, MaxFails, FailTimeout, Keepalive string
}

// SetPool applique les options de l'upstream.
func (s *Spec) SetPool(f PoolForm) error {
	if f.Method == "" && f.MaxFails == "" && f.FailTimeout == "" && f.Keepalive == "" {
		return s.checkPool()
	}
	if s.Pool == nil {
		return errors.New("les options d'upstream demandent au moins deux backends")
	}
	var err error
	switch f.Method {
	case "", "least_conn", "ip_hash":
		s.Pool.Method = f.Method
	default:
		return fmt.Errorf("méthode de répartition inconnue : %q", f.Method)
	}
	if f.MaxFails != "" {
		n, err := number("max_fails", f.MaxFails, 0, 100)
		if err != nil {
			return err
		}
		s.Pool.MaxFails = &n
	}
	if f.FailTimeout != "" {
		if s.Pool.FailTimeout, err = number("fail_timeout", f.FailTimeout, 1, 3600); err != nil {
			return err
		}
	}
	if f.Keepalive != "" {
		if s.Pool.Keepalive, err = number("keepalive", f.Keepalive, 0, 1024); err != nil {
			return err
		}
	}
	return s.checkPool()
}

func (s *Spec) checkPool() error {
	if s.Pool == nil {
		return nil
	}
	primary := false
	for _, server := range s.Pool.Servers {
		if !server.Backup {
			primary = true
		} else if s.Pool.Method == "ip_hash" {
			return errors.New("ip_hash ne permet pas de serveur de secours")
		}
	}
	if !primary {
		return errors.New("au moins un backend doit ne pas être en secours")
	}
	return nil
}

// Form préremplit le formulaire de régénération.
func (s Site) Form() PoolForm {
	if s.Pool == nil {
		if s.Host == "" {
			return PoolForm{}
		}
		return PoolForm{Backends: s.Backend()}
	}
	var lines []string
	for _, server := range s.Pool.Servers {
		line := server.address()
		if server.Weight > 0 {
			line += fmt.Sprintf(" poids=%d", server.Weight)
		}
		if server.Backup {
			line += " secours"
		}
		lines = append(lines, line)
	}
	f := PoolForm{Backends: strings.Join(lines, "\n"), Method: s.Pool.Method}
	if s.Pool.MaxFails != nil {
		f.MaxFails = strconv.Itoa(*s.Pool.MaxFails)
	}
	if s.Pool.FailTimeout > 0 {
		f.FailTimeout = strconv.Itoa(s.Pool.FailTimeout)
	}
	if s.Pool.Keepalive > 0 {
		f.Keepalive = strconv.Itoa(s.Pool.Keepalive)
	}
	return f
}

// proxy renvoie les blocs à placer avant « server », la cible du proxy_pass et
// la valeur de l'en-tête Connection.
func (s Spec) proxy() (blocks, target, connection string) {
	if s.Pool == nil {
		return "", s.Backend(), "$http_connection"
	}
	name := "rp_" + s.Domain
	var b strings.Builder
	fmt.Fprintf(&b, "upstream %s {\n", name)
	if s.Pool.Method != "" {
		fmt.Fprintf(&b, "    %s;\n", s.Pool.Method)
	}
	for _, server := range s.Pool.Servers {
		fmt.Fprintf(&b, "    server %s", server.address())
		if server.Weight > 0 {
			fmt.Fprintf(&b, " weight=%d", server.Weight)
		}
		if s.Pool.MaxFails != nil {
			fmt.Fprintf(&b, " max_fails=%d", *s.Pool.MaxFails)
		}
		if s.Pool.FailTimeout > 0 {
			fmt.Fprintf(&b, " fail_timeout=%ds", s.Pool.FailTimeout)
		}
		if server.Backup {
			b.WriteString(" backup")
		}
		b.WriteString(";\n")
	}
	if s.Pool.Keepalive > 0 {
		// keepalive doit suivre la méthode de répartition.
		fmt.Fprintf(&b, "    keepalive %d;\n", s.Pool.Keepalive)
	}
	b.WriteString("}\n\n")

	connection = "$http_connection"
	if s.Pool.Keepalive > 0 {
		// Connexions réutilisées : en-tête vide, sauf pour un WebSocket.
		sum := sha256.Sum256([]byte(s.Domain))
		connection = fmt.Sprintf("$rp_conn_%x", sum[:6])
		fmt.Fprintf(&b, "map $http_upgrade %s {\n    default upgrade;\n    \"\"      \"\";\n}\n\n", connection)
	}
	return b.String(), name, connection
}
