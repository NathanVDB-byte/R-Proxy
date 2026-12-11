// rproxy gère des reverse proxies Nginx en ligne de commande, avec une
// interface web facultative accessible par tunnel SSH.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const usage = `Usage (avec sudo) :
  rproxy list
  rproxy import                  liste les anciens vhosts qui peuvent être repris
  rproxy import <nom>
  rproxy add <domaine> --to hôte:port [--alias a.fr,b.fr] [--https] [--email moi@exemple.fr]
  rproxy add <domaine> --to "10.0.0.5:80 poids=2,10.0.0.6:80 secours"
             [--method least_conn|ip_hash] [--max-fails 3] [--fail-timeout 30] [--keepalive 32]
  rproxy cert list
  rproxy cert delete <nom>
  rproxy https <domaine> [--email moi@exemple.fr]
  rproxy enable <domaine>
  rproxy disable <domaine>
  rproxy remove <domaine>
  rproxy ui [--port 8080] [--idle 30m]

--https et la commande https acceptent les conditions d'utilisation de Let's Encrypt.`

func main() {
	if err := run(os.Args[1:], NewManager()); err != nil {
		fmt.Fprintln(os.Stderr, "Erreur :", err)
		os.Exit(1)
	}
}

func run(args []string, m *Manager) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(usage)
		return nil
	}
	if os.Geteuid() > 0 {
		return errors.New("rproxy modifie Nginx : lancez-le avec sudo")
	}
	cmd, rest := args[0], args[1:]

	switch cmd {
	case "list":
		sites, err := m.List()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "DOMAINE\tPROXY_PASS\tÉTAT\tHTTPS\tNOMS")
		for _, s := range sites {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", s.Domain, strings.Join(s.Targets, ","),
				yesNo(s.Enabled, "activé", "désactivé"), yesNo(s.HTTPS, "oui", "non"),
				strings.Join(s.ServerNames, ","))
		}
		if err := w.Flush(); err != nil {
			return err
		}
		for _, u := range m.Upstreams() {
			fmt.Printf("upstream %s : %s  (%s)\n", u.Name, strings.Join(u.Servers, ", "), u.File)
		}
		return nil

	case "ui":
		fl := flag.NewFlagSet("ui", flag.ContinueOnError)
		port := fl.Int("port", 8080, "port d'écoute sur 127.0.0.1")
		idle := fl.Duration("idle", 30*time.Minute, "arrêt après ce délai sans activité")
		if err := fl.Parse(rest); err != nil {
			return err
		}
		if fl.NArg() > 0 || *port < 1 || *port > 65535 || *idle <= 0 {
			return errors.New("options de ui invalides")
		}
		return serveUI(m, *port, *idle)

	case "cert":
		return runCert(m, rest)

	case "import":
		if len(rest) == 0 {
			found, blocked, err := m.Unmanaged()
			if err != nil {
				return err
			}
			fmt.Println("À importer :")
			for _, c := range found {
				fmt.Printf("  %s  ->  %s\n", c.Domain, strings.Join(c.Targets, ", "))
			}
			if len(blocked) > 0 {
				fmt.Println("Non importables :")
				for _, b := range blocked {
					fmt.Printf("  %s : %s\n", b.File, b.Reason)
				}
			}
			return nil
		}
		if len(rest) > 1 {
			return fmt.Errorf("argument en trop : %s", rest[1])
		}
		if err := m.Import(rest[0]); err != nil {
			return err
		}
		fmt.Println("Vhost importé :", rest[0])
		return nil

	case "add", "https", "enable", "disable", "remove":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return fmt.Errorf("domaine manquant\n\n%s", usage)
		}
		return runOnDomain(m, cmd, rest[0], rest[1:])
	}
	return fmt.Errorf("commande inconnue : %s\n\n%s", cmd, usage)
}

func runOnDomain(m *Manager, cmd, domain string, rest []string) error {
	fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var alias, email string
	var pool PoolForm
	var https bool
	if cmd == "add" {
		fl.StringVar(&pool.Backends, "to", "", "backends « hôte:port », séparés par des virgules")
		fl.StringVar(&pool.Method, "method", "", "répartition : least_conn ou ip_hash")
		fl.StringVar(&pool.MaxFails, "max-fails", "", "échecs avant mise à l'écart")
		fl.StringVar(&pool.FailTimeout, "fail-timeout", "", "durée de mise à l'écart, en secondes")
		fl.StringVar(&pool.Keepalive, "keepalive", "", "connexions gardées ouvertes")
		fl.StringVar(&alias, "alias", "", "autres domaines, séparés par des virgules")
		fl.BoolVar(&https, "https", false, "demander un certificat")
	}
	if cmd == "add" || cmd == "https" {
		fl.StringVar(&email, "email", "", "adresse pour Let's Encrypt")
	}
	if err := fl.Parse(rest); err != nil {
		return err
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("argument en trop : %s", fl.Arg(0))
	}

	var err error
	switch cmd {
	case "add":
		var s Spec
		if s, err = NewSpec(domain, alias, pool.Backends); err != nil {
			return err
		}
		if err = s.SetPool(pool); err != nil {
			return err
		}
		if _, err = cleanEmail(email); err != nil {
			return err
		}
		if err = m.Add(s); err != nil {
			return err
		}
		fmt.Println("Vhost créé et activé :", s.Domain)
		if https {
			if err = m.HTTPS(s.Domain, email); err != nil {
				return fmt.Errorf("le vhost reste en HTTP.\n%w", err)
			}
			fmt.Println("Certificat installé.")
		}
		return nil
	case "https":
		err = m.HTTPS(domain, email)
	case "enable":
		err = m.Enable(domain)
	case "disable":
		err = m.Disable(domain)
	case "remove":
		err = m.Remove(domain)
	}
	if err == nil {
		fmt.Println("OK")
	}
	return err
}

func runCert(m *Manager, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "list":
		certs, incomplete, err := m.Certificates()
		if err != nil {
			return err
		}
		if incomplete != nil {
			fmt.Fprintln(os.Stderr, "Attention, utilisation non vérifiée :", incomplete)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "CERTIFICAT\tEXPIRE\tUTILISÉ PAR\tDOMAINES")
		for _, c := range certs {
			used := strings.Join(c.UsedBy, ",")
			if used == "" {
				used = yesNo(incomplete == nil, "inutilisé", "?")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Name, c.Expiry(), used, strings.Join(c.Domains, ","))
		}
		return w.Flush()
	case len(args) == 2 && args[0] == "delete":
		if err := m.DeleteCertificate(args[1]); err != nil {
			return err
		}
		fmt.Println("Certificat supprimé :", args[1])
		return nil
	}
	return fmt.Errorf("usage : rproxy cert list | rproxy cert delete <nom>")
}

func yesNo(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}
