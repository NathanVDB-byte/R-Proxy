package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testManager travaille dans un dossier temporaire et simule nginx, systemctl
// et certbot. Les liens sont simulés par des fichiers, pour tourner partout.
func testManager(t *testing.T, fail func(name string, args []string) bool) *Manager {
	t.Helper()
	dir := t.TempDir()
	m := NewManager()
	m.Available = filepath.Join(dir, "available")
	m.Enabled = filepath.Join(dir, "enabled")
	m.LockFile = filepath.Join(dir, "lock")
	for _, d := range []string{m.Available, m.Enabled} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m.run = func(name string, args ...string) (string, error) {
		if fail != nil && fail(name, args) {
			return "échec simulé", errors.New("exit 1")
		}
		return "", nil
	}
	m.symlink = func(target, link string) error { return os.WriteFile(link, []byte(target), 0o644) }
	m.readlink = func(link string) (string, error) {
		b, err := os.ReadFile(link)
		if err == nil && !filepath.IsAbs(string(b)) && !strings.HasPrefix(string(b), "..") {
			err = errors.New("pas un lien")
		}
		return string(b), err
	}
	m.ConfD = filepath.Join(dir, "conf.d")
	m.MainConf = filepath.Join(dir, "nginx.conf")
	m.LetsEncrypt = filepath.Join(dir, "letsencrypt")
	return m
}

func spec(t *testing.T) Spec {
	t.Helper()
	s, err := NewSpec("App.Example.fr", "www.example.fr", "10.0.0.5:8080")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewSpecRejectsDangerousInput(t *testing.T) {
	bad := [][3]string{
		{"../../etc/cron.d/x", "", "10.0.0.5:80"},
		{"a.fr/../b.fr", "", "10.0.0.5:80"},
		{"-a.fr", "", "10.0.0.5:80"},
		{"localhost", "", "10.0.0.5:80"},
		{"a.fr');alert(1);//", "", "10.0.0.5:80"},
		{"a.fr\nload_module x;", "", "10.0.0.5:80"},
		{"a.fr", "b.fr; root /", "10.0.0.5:80"},
		{"a.fr", "", "10.0.0.5;}:80"},
		{"a.fr", "", "x y:80"},
		{"a.fr", "", "999.1.1.1:80"},
		{"a.fr", "", "0.0.0.0:80"},
		{"a.fr", "", "10.0.0.5:0"},
		{"a.fr", "", "10.0.0.5:70000"},
		{"a.fr", "", "10.0.0.5:80;"},
		{"a.fr", "", "[fe80::1%eth0]:80"},
	}
	for _, c := range bad {
		if _, err := NewSpec(c[0], c[1], c[2]); err == nil {
			t.Errorf("accepté à tort : %q", c)
		}
	}
	for _, backend := range []string{"10.0.0.5:80", "nas:5000", "service.local:3000", "[fd00::1]:8080"} {
		s, err := NewSpec("a.example.fr", "", backend)
		if err != nil {
			t.Errorf("%s refusé : %v", backend, err)
		} else if s.Backend() != backend {
			t.Errorf("backend %q devenu %q", backend, s.Backend())
		}
	}
}

func TestLifecycle(t *testing.T) {
	m := testManager(t, nil)
	if err := m.Add(spec(t)); err != nil {
		t.Fatal(err)
	}
	sites, err := m.List()
	if err != nil || len(sites) != 1 || !sites[0].Enabled || sites[0].HTTPS {
		t.Fatalf("liste inattendue : %+v %v", sites, err)
	}
	conf, _ := os.ReadFile(m.confPath("app.example.fr"))
	for _, want := range []string{"server_name app.example.fr www.example.fr;", "proxy_pass http://10.0.0.5:8080;"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("%q absent de la configuration", want)
		}
	}
	if err := m.Add(spec(t)); err == nil {
		t.Error("doublon accepté")
	}
	other, _ := NewSpec("www.example.fr", "", "10.0.0.6:80")
	if err := m.Add(other); err == nil {
		t.Error("nom déjà pris par un alias accepté")
	}
	if err := m.Disable("app.example.fr"); err != nil || exists(m.linkPath("app.example.fr")) {
		t.Fatal("désactivation :", err)
	}
	if err := m.Enable("app.example.fr"); err != nil || !exists(m.linkPath("app.example.fr")) {
		t.Fatal("activation :", err)
	}
	if err := m.Remove("app.example.fr"); err != nil || exists(m.confPath("app.example.fr")) {
		t.Fatal("suppression :", err)
	}
}

func TestRollbackWhenReloadFails(t *testing.T) {
	broken := false
	m := testManager(t, func(name string, _ []string) bool { return broken && name == "systemctl" })

	broken = true
	if err := m.Add(spec(t)); err == nil {
		t.Fatal("l'échec aurait dû remonter")
	}
	if exists(m.confPath("app.example.fr")) || exists(m.linkPath("app.example.fr")) {
		t.Fatal("fichiers laissés après un ajout raté")
	}

	broken = false
	if err := m.Add(spec(t)); err != nil {
		t.Fatal(err)
	}
	broken = true
	if err := m.Disable("app.example.fr"); err == nil || !exists(m.linkPath("app.example.fr")) {
		t.Fatal("désactivation non annulée")
	}
	if err := m.Remove("app.example.fr"); err == nil || !exists(m.confPath("app.example.fr")) || !exists(m.linkPath("app.example.fr")) {
		t.Fatal("suppression non annulée")
	}
}

func TestForeignFilesAreNeverTouched(t *testing.T) {
	m := testManager(t, nil)
	path := m.confPath("panel.example.fr")
	if err := os.WriteFile(path, []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, _ := NewSpec("panel.example.fr", "", "10.0.0.5:80")
	if m.Add(s) == nil || m.Remove("panel.example.fr") == nil || m.Disable("panel.example.fr") == nil {
		t.Fatal("un fichier étranger a été pris en charge")
	}
	if b, _ := os.ReadFile(path); string(b) != "server {}\n" {
		t.Fatal("fichier étranger modifié")
	}
}

func TestCertbotArguments(t *testing.T) {
	var got []string
	m := testManager(t, func(name string, args []string) bool {
		if name == "certbot" {
			got = args
		}
		return false
	})
	if err := m.Add(spec(t)); err != nil {
		t.Fatal(err)
	}
	if err := m.HTTPS("app.example.fr", ""); err != nil {
		t.Fatal(err)
	}
	line := strings.Join(got, " ")
	if !strings.HasSuffix(line, "-d app.example.fr -d www.example.fr") {
		t.Errorf("domaines manquants : %s", line)
	}
	if m.HTTPS("app.example.fr", "--pre-hook=id") == nil {
		t.Error("e-mail piégé accepté")
	}
}

func TestWebProtections(t *testing.T) {
	m := testManager(t, nil)
	u, err := newUI(m, 8080)
	if err != nil {
		t.Fatal(err)
	}
	h := u.handler()
	const origin = "http://127.0.0.1:8080"
	cookie := &http.Cookie{Name: cookieName, Value: u.token}
	form := url.Values{"csrf": {u.csrf}, "domain": {"a.example.fr"}, "backends": {"10.0.0.5:80"}}

	do := func(method, target, orig string, c *http.Cookie, f url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if orig != "" {
			r.Header.Set("Origin", orig)
		}
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	refused := map[string]*httptest.ResponseRecorder{
		"sans cookie":      do("GET", origin+"/", "", nil, nil),
		"mauvais jeton":    do("GET", origin+"/?token=abc", "", nil, nil),
		"mauvais hôte":     do("GET", "http://evil.example:8080/", "", cookie, nil),
		"sans origine":     do("POST", origin+"/add", "", cookie, form),
		"autre origine":    do("POST", origin+"/add", "http://evil.example", cookie, form),
		"autre port local": do("POST", origin+"/add", "http://127.0.0.1:3000", cookie, form),
		"sans csrf":        do("POST", origin+"/add", origin, cookie, url.Values{"domain": {"a.example.fr"}}),
	}
	for name, w := range refused {
		if w.Code != http.StatusForbidden {
			t.Errorf("%s : code %d au lieu de 403", name, w.Code)
		}
	}
	if sites, _ := m.List(); len(sites) != 0 {
		t.Fatal("une requête refusée a créé un vhost")
	}

	if w := do("GET", origin+"/?token="+u.token, "", nil, nil); w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		t.Errorf("connexion par jeton : %d", w.Code)
	}
	if w := do("POST", origin+"/add", origin, cookie, form); w.Code != http.StatusSeeOther {
		t.Fatalf("ajout : %d %s", w.Code, w.Body)
	}
	w := do("GET", origin+"/", "", cookie, nil)
	for _, want := range []string{"Vhost créé et activé.", "a.example.fr", "http://10.0.0.5:80"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%q absent de la page", want)
		}
	}
	do("POST", origin+"/remove", origin, cookie, form)
	if sites, _ := m.List(); len(sites) != 1 {
		t.Error("supprimé sans confirmation")
	}
}

func TestEditor(t *testing.T) {
	failing := ""
	m := testManager(t, func(name string, _ []string) bool { return name == failing })
	if err := m.Add(spec(t)); err != nil {
		t.Fatal(err)
	}
	const d = "app.example.fr"
	read := func() string {
		b, _ := os.ReadFile(m.confPath(d))
		return string(b)
	}
	original := read()

	_, config, seen, err := m.Config(d)
	if err != nil || strings.Contains(config, metaPrefix) {
		t.Fatal("lecture :", err, config)
	}
	edited := strings.Replace(config, "location / {", "client_max_body_size 2g;\r\n    location / {", 1)
	if err := m.SaveConfig(d, edited, seen); err != nil {
		t.Fatal(err)
	}
	site, _ := m.existing(d)
	if !site.Custom || !strings.Contains(read(), "client_max_body_size 2g;") || strings.Contains(read(), "\r") {
		t.Fatalf("modification non appliquée : %s", read())
	}
	if m.SaveConfig(d, edited, seen) == nil {
		t.Error("une page périmée a écrasé le fichier")
	}
	if err := m.Restore(d); err != nil || read() != original {
		t.Fatal("restauration :", err)
	}

	// Un test en échec laisse le fichier intact.
	_, _, seen, _ = m.Config(d)
	failing = "systemctl"
	if m.SaveConfig(d, "server { }", seen) == nil || read() != original {
		t.Fatal("modification ratée non annulée")
	}
	failing = ""

	// Un vhost désactivé le reste après modification.
	if err := m.Disable(d); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveConfig(d, config, seen); err != nil || exists(m.linkPath(d)) {
		t.Fatal("vhost désactivé :", err)
	}

	other, _ := NewSpec("b.example.fr", "", "10.0.0.6:80")
	if err := m.Add(other); err != nil {
		t.Fatal(err)
	}
	_, config, seen, _ = m.Config("b.example.fr")
	if m.SaveConfig("b.example.fr", strings.Replace(config, "server_name b.example.fr;", "server_name www.example.fr;", 1), seen) == nil {
		t.Error("nom d'un autre vhost accepté")
	}
}

func TestReconfigureKeepsOldFileWhenCertbotFails(t *testing.T) {
	certbotFails := false
	m := testManager(t, func(name string, _ []string) bool { return certbotFails && name == "certbot" })
	if err := m.Add(spec(t)); err != nil {
		t.Fatal(err)
	}
	path := m.confPath("app.example.fr")
	content, _ := os.ReadFile(path)
	withTLS := string(content) + "# ajouté par certbot\nserver { ssl_certificate /x; }\n"
	if err := os.WriteFile(path, []byte(withTLS), 0o644); err != nil {
		t.Fatal(err)
	}
	next, _ := NewSpec("app.example.fr", "", "10.0.0.9:80")
	certbotFails = true
	if m.Reconfigure(next) == nil {
		t.Fatal("l'échec aurait dû remonter")
	}
	if b, _ := os.ReadFile(path); string(b) != withTLS {
		t.Fatal("ancienne configuration non remise")
	}
	certbotFails = false
	if err := m.Reconfigure(next); err != nil {
		t.Fatal(err)
	}
	site, _ := m.existing("app.example.fr")
	if len(site.Targets) != 1 || site.Targets[0] != "http://10.0.0.9:80" {
		t.Errorf("backend : %v", site.Targets)
	}
}

// Avec RPROXY_PREVIEW=dossier, les pages sont aussi écrites sur le disque
// pour être regardées dans un navigateur.
func TestWebPages(t *testing.T) {
	m := testManager(t, nil)
	for _, c := range [][3]string{
		{"cloud.ryvatek.lab", "files.ryvatek.lab", "10.0.0.5:8080"},
		{"git.ryvatek.lab", "", "10.0.0.12:3000,10.0.0.13:3000 secours"},
		{"wiki.ryvatek.lab", "", "nas.local:80"},
	} {
		s, err := NewSpec(c[0], c[1], c[2])
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Disable("wiki.ryvatek.lab"); err != nil {
		t.Fatal(err)
	}
	old := "server {\n    server_name intranet.ryvatek.lab;\n    location / { proxy_pass http://10.0.0.20:8000; }\n}\n"
	if err := os.WriteFile(m.confPath("intranet.ryvatek.lab"), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	app := "upstream app_backend {\n    server 10.0.0.31:8000;\n    server 10.0.0.32:8000 backup;\n}\nserver {\n    server_name app.ryvatek.lab;\n    location / { proxy_pass http://app_backend; }\n}\n"
	for file, content := range map[string]string{"webapp": app, "default": "server { root /var/www/html; }\n"} {
		if err := os.WriteFile(filepath.Join(m.Available, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := newUI(m, 8080)
	h := u.handler()
	pages := map[string]string{"index": "/", "edit": "/edit?domain=cloud.ryvatek.lab", "certs": "/certs", "logo": "/logo.png"}
	fakeCert(t, m, "ancien.ryvatek.lab")
	for name, path := range pages {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8080"+path, nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: u.token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s : %d %s", path, w.Code, w.Body)
		}
		if dir := os.Getenv("RPROXY_PREVIEW"); dir != "" {
			file, content := name+".html", strings.ReplaceAll(w.Body.String(), `="/logo.png"`, `="logo.png"`)
			if name == "logo" {
				file = "logo.png"
			}
			if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Un fichier tel que l'ancien script le créait, puis modifié par Certbot.
const oldVhost = `server {
    server_name old.example.fr www.old.example.fr;

    location / {
        proxy_pass http://10.0.0.7:3000;
        proxy_set_header Host $host;
        client_max_body_size 1g; # ajout manuel
    }

    listen 443 ssl; # managed by Certbot
    ssl_certificate /etc/letsencrypt/live/old.example.fr/fullchain.pem; # managed by Certbot
}
server {
    if ($host = old.example.fr) {
        return 301 https://$host$request_uri;
    } # managed by Certbot
    listen 80;
    server_name old.example.fr www.old.example.fr;
    return 404; # managed by Certbot
}
`

func TestImport(t *testing.T) {
	m := testManager(t, nil)
	write := func(domain, content string) {
		if err := os.WriteFile(m.confPath(domain), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("old.example.fr", oldVhost)
	write("panel.example.fr", "server { location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; } }\n")
	write("secure.example.fr", "server {\n    server_name secure.example.fr;\n    location / { proxy_pass https://10.0.0.8; }\n}\n")
	if err := os.WriteFile(m.linkPath("old.example.fr"), []byte(m.confPath("old.example.fr")), 0o644); err != nil {
		t.Fatal(err)
	}

	found, _, err := m.Unmanaged()
	if err != nil || len(found) != 3 || found[0].Domain != "old.example.fr" {
		t.Fatalf("candidats : %+v %v", found, err)
	}
	for _, bad := range []string{"../old.example.fr", "absent.example.fr"} {
		if m.Import(bad) == nil {
			t.Errorf("import accepté à tort : %s", bad)
		}
	}
	if err := m.Import("old.example.fr"); err != nil {
		t.Fatal(err)
	}
	content, _ := os.ReadFile(m.confPath("old.example.fr"))
	if !strings.HasSuffix(string(content), oldVhost) {
		t.Fatal("la configuration a été modifiée")
	}
	if orig, _ := os.ReadFile(m.confPath("old.example.fr") + ".orig"); string(orig) != oldVhost {
		t.Fatal("copie d'origine absente")
	}
	site, err := m.existing("old.example.fr")
	if err != nil || !site.Enabled || !site.HTTPS || !site.Custom || site.Host != "10.0.0.7" || site.Port != 3000 ||
		len(site.Aliases) != 1 || site.Aliases[0] != "www.old.example.fr" {
		t.Fatalf("vhost importé : %+v %v", site, err)
	}
	if m.Import("old.example.fr") == nil {
		t.Error("double import accepté")
	}

	if err := m.Import("secure.example.fr"); err != nil {
		t.Fatal(err)
	}
	s, _ := NewSpec("secure.example.fr", "", "10.0.0.8:443")
	if m.Reconfigure(s) == nil {
		t.Error("régénération d'un backend HTTPS acceptée")
	}
	if err := m.Remove("secure.example.fr"); err != nil || !exists(m.confPath("secure.example.fr")+".orig") {
		t.Error("la copie d'origine doit survivre à la suppression :", err)
	}
}

func TestAnyFileNameAndUpstreams(t *testing.T) {
	m := testManager(t, nil)
	put := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const app = `upstream mon_backend {
    least_conn;
    server 10.0.0.1:8000 weight=2; # principal
    server 10.0.0.2:8000 backup;
}
server {
    server_name webapp.example.fr;
    location / { proxy_pass http://mon_backend; }
}
`
	// Fichier ordinaire dans sites-enabled, sans extension.
	put(filepath.Join(m.Enabled, "monapp"), app)
	put(filepath.Join(m.Available, "static"), "server { root /var/www; }\n")
	put(filepath.Join(m.Available, "up.conf"), "upstream autre { server 10.0.0.3:80; }\n")
	put(filepath.Join(m.Available, "vieux.bak"), app)

	if ups := m.Upstreams(); len(ups) != 2 || ups[1].Name != "mon_backend" || len(ups[1].Servers) != 2 {
		t.Fatalf("upstreams : %+v", ups)
	}
	found, blocked, err := m.Unmanaged()
	if err != nil || len(found) != 1 || !found[0].InEnabled || len(found[0].Upstreams) != 1 || len(blocked) != 2 {
		t.Fatalf("candidats : %+v refusés : %+v %v", found, blocked, err)
	}
	for _, bad := range []string{"static", "up.conf", "vieux.bak", "..", "a/b", ".caché"} {
		if m.Import(bad) == nil {
			t.Errorf("import accepté à tort : %s", bad)
		}
	}
	if err := m.Import("monapp"); err != nil {
		t.Fatal(err)
	}
	site, err := m.existing("monapp")
	if err != nil || !site.Enabled || len(site.Upstreams) != 1 || site.CanRegenerate() {
		t.Fatalf("vhost importé : %+v %v", site, err)
	}
	if b, _ := os.ReadFile(filepath.Join(m.Available, "monapp")); !strings.HasSuffix(string(b), app) {
		t.Fatal("configuration modifiée")
	}
	if err := m.Disable("monapp"); err != nil || exists(filepath.Join(m.Enabled, "monapp")) {
		t.Fatal("désactivation :", err)
	}
	if err := m.Enable("monapp"); err != nil {
		t.Fatal("activation :", err)
	}
	if err := m.HTTPS("monapp", ""); err != nil {
		t.Fatal("certificat :", err)
	}
	_, config, seen, _ := m.Config("monapp")
	if err := m.SaveConfig("monapp", config+"# note\n", seen); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove("monapp"); err != nil || exists(filepath.Join(m.Available, "monapp")) {
		t.Fatal("suppression :", err)
	}
}
