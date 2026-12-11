package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// L'interface n'écoute que sur la machine elle-même : on y accède par un
// tunnel SSH. Elle n'utilise aucun JavaScript.

//go:embed ui.html
var uiHTML string

//go:embed assets/logo.png
var logoPNG []byte

//go:embed assets/favicon.png
var faviconPNG []byte

var uiTemplate = template.Must(template.New("ui").Funcs(template.FuncMap{
	"join": strings.Join,
}).Parse(uiHTML))

func image(data []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(data)
	}
}

const cookieName = "rproxy_session"

type ui struct {
	m     *Manager
	port  int
	token string // ouvre la session
	csrf  string // accompagne chaque formulaire
	touch func() // repousse l'arrêt pour inactivité

	mu      sync.Mutex
	message string
	failed  bool
}

func randomHex() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newUI(m *Manager, port int) (*ui, error) {
	token, err := randomHex()
	if err != nil {
		return nil, err
	}
	csrf, err := randomHex()
	if err != nil {
		return nil, err
	}
	return &ui{m: m, port: port, token: token, csrf: csrf, touch: func() {}}, nil
}

func same(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (u *ui) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", u.index)
	mux.HandleFunc("GET /logo.png", image(logoPNG))
	mux.HandleFunc("GET /favicon.png", image(faviconPNG))
	mux.HandleFunc("GET /edit", u.edit)
	mux.HandleFunc("GET /certs", u.certs)
	mux.HandleFunc("POST /cert-delete", u.deleteCert)
	mux.HandleFunc("POST /save", u.save)
	mux.HandleFunc("POST /restore", u.action(func(r *http.Request) (string, error) {
		return "Version précédente restaurée.", u.m.Restore(r.PostFormValue("domain"))
	}))
	mux.HandleFunc("POST /regenerate", u.action(u.regenerate))
	mux.HandleFunc("POST /import", u.action(func(r *http.Request) (string, error) {
		return "Vhost importé, sa configuration Nginx n'a pas changé.", u.m.Import(r.PostFormValue("domain"))
	}))
	mux.HandleFunc("POST /add", u.action(u.add))
	mux.HandleFunc("POST /enable", u.action(func(r *http.Request) (string, error) {
		return "Vhost activé.", u.m.Enable(r.PostFormValue("domain"))
	}))
	mux.HandleFunc("POST /disable", u.action(func(r *http.Request) (string, error) {
		return "Vhost désactivé.", u.m.Disable(r.PostFormValue("domain"))
	}))
	mux.HandleFunc("POST /remove", u.action(func(r *http.Request) (string, error) {
		if r.PostFormValue("confirm") != "yes" {
			return "", errors.New("cochez « confirmer » pour supprimer")
		}
		return "Vhost supprimé.", u.m.Remove(r.PostFormValue("domain"))
	}))
	mux.HandleFunc("POST /https", u.action(func(r *http.Request) (string, error) {
		return "Certificat installé.", u.m.HTTPS(r.PostFormValue("domain"), "")
	}))
	return u.protect(mux)
}

// protect applique les contrôles communs à toutes les requêtes.
func (u *ui) protect(next http.Handler) http.Handler {
	port := strconv.Itoa(u.port)
	hosts := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")

		// Un nom d'hôte inattendu trahit une attaque par « DNS rebinding ».
		if !hosts[r.Host] {
			http.Error(w, "Hôte refusé.", http.StatusForbidden)
			return
		}

		// Première visite : on échange le jeton de l'adresse contre un cookie.
		if t := r.URL.Query().Get("token"); t != "" && r.Method == http.MethodGet {
			if !same(t, u.token) {
				http.Error(w, "Jeton invalide.", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: u.token, Path: "/",
				HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}

		c, err := r.Cookie(cookieName)
		if err != nil || !same(c.Value, u.token) {
			http.Error(w, "Accès refusé : ouvrez l'adresse affichée dans le terminal.", http.StatusForbidden)
			return
		}

		if r.Method == http.MethodPost {
			if r.Header.Get("Origin") != "http://"+r.Host {
				http.Error(w, "Origine refusée.", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4*maxConfig)
			if !same(r.PostFormValue("csrf"), u.csrf) {
				http.Error(w, "Formulaire expiré, rechargez la page.", http.StatusForbidden)
				return
			}
		}

		u.touch()
		next.ServeHTTP(w, r)
	})
}

func formSpec(r *http.Request) (Spec, error) {
	f := PoolForm{
		Backends:    r.PostFormValue("backends"),
		Method:      r.PostFormValue("method"),
		MaxFails:    strings.TrimSpace(r.PostFormValue("max_fails")),
		FailTimeout: strings.TrimSpace(r.PostFormValue("fail_timeout")),
		Keepalive:   strings.TrimSpace(r.PostFormValue("keepalive")),
	}
	s, err := NewSpec(r.PostFormValue("domain"), r.PostFormValue("aliases"), f.Backends)
	if err != nil {
		return Spec{}, err
	}
	return s, s.SetPool(f)
}

// certs affiche les certificats et le résultat de la dernière action.
func (u *ui) certs(w http.ResponseWriter, _ *http.Request) {
	certs, incomplete, err := u.m.Certificates()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data := struct {
		Certs      []Certificate
		CSRF       string
		Message    string
		Failed     bool
		Incomplete string
	}{Certs: certs, CSRF: u.csrf}
	if incomplete != nil {
		data.Incomplete = incomplete.Error()
	}
	u.mu.Lock()
	data.Message, data.Failed, u.message = u.message, u.failed, ""
	u.mu.Unlock()
	u.render(w, "certs", data)
}

func (u *ui) deleteCert(w http.ResponseWriter, r *http.Request) {
	err := errors.New("confirmez la suppression")
	if r.PostFormValue("confirm") == "yes" {
		err = u.m.DeleteCertificate(r.PostFormValue("name"))
	}
	if err != nil {
		u.flash(err.Error(), true)
	} else {
		u.flash("Certificat supprimé.", false)
	}
	u.touch()
	http.Redirect(w, r, "/certs", http.StatusSeeOther)
}

func (u *ui) regenerate(r *http.Request) (string, error) {
	if r.PostFormValue("confirm") != "yes" {
		return "", errors.New("cochez la case de confirmation pour régénérer")
	}
	s, err := formSpec(r)
	if err != nil {
		return "", err
	}
	return "Vhost régénéré.", u.m.Reconfigure(s)
}

type editPage struct {
	Site    Site
	CSRF    string
	Config  string
	Version string
	Backup  bool
	Message string
	Failed  bool
}

func (u *ui) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := uiTemplate.ExecuteTemplate(w, name, data); err != nil {
		fmt.Fprintln(os.Stderr, "page :", err)
	}
}

func (u *ui) edit(w http.ResponseWriter, r *http.Request) {
	site, config, version, err := u.m.Config(r.URL.Query().Get("domain"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	u.render(w, "edit", editPage{Site: site, CSRF: u.csrf, Config: config,
		Version: version, Backup: u.m.hasBackup(site.Domain)})
}

// save réaffiche le texte saisi en cas d'erreur, pour ne rien faire perdre.
func (u *ui) save(w http.ResponseWriter, r *http.Request) {
	domain, text := r.PostFormValue("domain"), r.PostFormValue("config")
	err := u.m.SaveConfig(domain, text, r.PostFormValue("version"))
	u.touch()
	if err == nil {
		u.flash("Configuration enregistrée et Nginx rechargé.", false)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	site, _, _, loadErr := u.m.Config(domain)
	if loadErr != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	u.render(w, "edit", editPage{Site: site, CSRF: u.csrf, Config: text,
		Version: r.PostFormValue("version"), Backup: u.m.hasBackup(site.Domain),
		Message: err.Error(), Failed: true})
}

func (u *ui) flash(message string, failed bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.message, u.failed = message, failed
}

func (u *ui) add(r *http.Request) (string, error) {
	s, err := formSpec(r)
	if err != nil {
		return "", err
	}
	if err := u.m.Add(s); err != nil {
		return "", err
	}
	if r.PostFormValue("https") != "yes" {
		return "Vhost créé et activé.", nil
	}
	if err := u.m.HTTPS(s.Domain, ""); err != nil {
		return "", fmt.Errorf("vhost créé en HTTP, mais pas de certificat.\n%w", err)
	}
	return "Vhost créé avec HTTPS.", nil
}

// action exécute une modification puis revient à la liste avec son résultat.
func (u *ui) action(fn func(*http.Request) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		msg, err := fn(r)
		if err != nil {
			msg = err.Error()
		}
		u.flash(msg, err != nil)
		u.touch()
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

func (u *ui) index(w http.ResponseWriter, _ *http.Request) {
	sites, err := u.m.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	active := 0
	for _, s := range sites {
		if s.Enabled {
			active++
		}
	}
	unmanaged, blocked, err := u.m.Unmanaged()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.mu.Lock()
	data := struct {
		Sites     []Site
		Unmanaged []Candidate
		Blocked   []Blocked
		Upstreams []Upstream
		NewForm   PoolForm
		Active    int
		CSRF      string
		Message   string
		Failed    bool
	}{sites, unmanaged, blocked, u.m.Upstreams(), PoolForm{}, active, u.csrf, u.message, u.failed}
	u.message = ""
	u.mu.Unlock()

	u.render(w, "index", data)
}

// serveUI sert l'interface jusqu'à Ctrl+C, la fermeture de la session SSH
// ou la fin du délai d'inactivité.
func serveUI(m *Manager, port int, idle time.Duration) error {
	u, err := newUI(m, port)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	timer := time.AfterFunc(idle, stop)
	u.touch = func() { timer.Reset(idle) }

	srv := &http.Server{
		Handler:           u.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       time.Minute,
	}

	fmt.Printf("Interface disponible (Ctrl+C pour arrêter) :\n\n  http://%s/?token=%s\n\n", addr, u.token)
	fmt.Printf("Arrêt automatique après %s sans activité.\n", idle)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}

	// On laisse l'opération en cours se terminer avant de quitter.
	shutdown, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	return srv.Shutdown(shutdown)
}
