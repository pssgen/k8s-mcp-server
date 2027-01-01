package kube

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/client-go/rest"
)

// apiServer imitates the few endpoints that discovery and listing need.
func apiServer(t *testing.T) *Client {
	t.Helper()
	pages := map[string]string{
		"/api":  `{"kind":"APIVersions","versions":["v1"]}`,
		"/apis": `{"kind":"APIGroupList","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}}]}`,
		"/api/v1": `{"kind":"APIResourceList","groupVersion":"v1","resources":[
			{"name":"secrets","singularName":"secret","kind":"Secret","namespaced":true,"verbs":["get"]},
			{"name":"nodes","singularName":"node","kind":"Node","namespaced":false,"verbs":["get"],"shortNames":["no"]}]}`,
		"/apis/apps/v1": `{"kind":"APIResourceList","groupVersion":"apps/v1","resources":[
			{"name":"deployments","singularName":"deployment","kind":"Deployment","namespaced":true,"verbs":["get"],"shortNames":["deploy"]}]}`,
		"/apis/apps/v1/deployments": `{"kind":"Table","metadata":{"continue":"x","remainingItemCount":7},
			"columnDefinitions":[{"name":"Name","priority":0},{"name":"Ready","priority":0},{"name":"Images","priority":1}],
			"rows":[{"cells":["web","1/1","img token=hunter2"],"object":{"metadata":{"name":"web","namespace":"shop"}}}]}`,
		"/api/v1/nodes": `{"kind":"NodeList","metadata":{},"items":[{"metadata":{"name":"n1"}}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "secrets") {
			t.Errorf("requested %s", r.URL.Path)
		}
		body, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(&rest.Config{Host: srv.URL}, "default")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestResolveAndListTable(t *testing.T) {
	c := apiServer(t)
	for _, name := range []string{"Deployment", "deployments", "deploy", "deployments.apps", " Deployment.apps "} {
		if r, err := c.Resolve(name); err != nil || r.Kind != "Deployment" || !r.Namespaced || r.Group != "apps" {
			t.Errorf("Resolve(%q) = %+v, %v", name, r, err)
		}
	}
	for name, code := range map[string]string{"Secret": CodeRefused, "secrets": CodeRefused, "widgets": CodeInvalidInput, "": CodeInvalidInput} {
		if _, err := c.Resolve(name); err == nil || WrapError(err).Code != code {
			t.Errorf("Resolve(%q): want %s, got %v", name, code, err)
		}
	}
	r, _ := c.Resolve("deploy")
	got, err := c.ListTable(t.Context(), r, "", "", 1)
	if err != nil || strings.Join(got.Columns, ",") != "Namespace,Name,Ready" || strings.Join(got.Rows[0], ",") != "shop,web,1/1" || !got.More || got.Remaining != 7 {
		t.Errorf("table = %+v, %v", got, err)
	}
	r, _ = c.Resolve("no")
	got, err = c.ListTable(t.Context(), r, "", "", 1)
	if err != nil || r.Namespaced || got.Columns[0] != "Name" || got.Rows[0][0] != "n1" {
		t.Errorf("plain list = %+v, %v", got, err)
	}
}

func TestTidy(t *testing.T) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(`{"kind":"X","metadata":{"name":"x","uid":"u","managedFields":[1],"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"hunter2"}},
		"spec":{"clientSecret":"hunter2","secretName":"keep-me","replicas":3,"tls":true,
			"secretKeyRef":{"name":"creds","key":"password"},
			"args":["--password","hunter2","--port","80"],
			"env":[{"name":"DB_PASS","value":"hunter2"},{"name":"MODE","value":"prod"}]},
		"data":{"url":"pg://u:hunter2@db/x","app.conf":"db_password = hunter2\nmode=fast"}}`), &obj); err != nil {
		t.Fatal(err)
	}
	out, truncated, err := tidy(obj)
	b, _ := json.Marshal(out)
	s := string(b)
	if err != nil || truncated {
		t.Errorf("err %v, truncated %v", err, truncated)
	}
	for _, bad := range []string{"hunter2", "managedFields", "uid", "last-applied"} {
		if strings.Contains(s, bad) {
			t.Errorf("output contains %s: %s", bad, s)
		}
	}
	for _, good := range []string{`"secretName":"keep-me"`, `"key":"password"`, `"replicas":3`, `"80"`, `"value":"prod"`, "mode=fast"} {
		if !strings.Contains(s, good) {
			t.Errorf("output lacks %s: %s", good, s)
		}
	}
	var items []any
	for range 5000 {
		items = append(items, strings.Repeat("x", 100))
	}
	out, truncated, err = tidy(map[string]any{"items": items, "text": strings.Repeat("y", 1<<20)})
	if b, _ := json.Marshal(out); err != nil || !truncated || len(b) > maxObjectBytes {
		t.Errorf("large object: %d bytes, truncated %v, %v", len(b), truncated, err)
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	write := func(current string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"apiVersion":"v1","kind":"Config","current-context":"`+current+`",
			"clusters":[{"name":"c","cluster":{"server":"https://127.0.0.1:1"}}],"users":[{"name":"u","user":{}}],
			"contexts":[{"name":"dev","context":{"cluster":"c","user":"u","namespace":"app"}},{"name":"a/prod","context":{"cluster":"c","user":"u"}}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("dev")
	cs, err := Load(path, "", "test")
	if err != nil || len(cs.List()) != 2 || cs.Default() != "dev" {
		t.Fatalf("all contexts: %+v, %v", cs, err)
	}
	if c, err := cs.Get(""); err != nil || c.Name != "dev" || c.DefaultNamespace != "app" {
		t.Errorf("default = %+v, %v", c, err)
	}
	if c, err := cs.Get("a/prod"); err != nil || c.DefaultNamespace != "default" {
		t.Errorf("a/prod = %+v, %v", c, err)
	}
	// Naming a context limits the server to it.
	cs, err = Load(path, "a/prod", "test")
	if err != nil || len(cs.List()) != 1 || cs.Has("dev") {
		t.Errorf("pinned: %+v, %v", cs, err)
	}
	if _, err := cs.Get("dev"); err == nil {
		t.Error("a pinned server reached another context")
	}
	if _, err := Load(path, "nope", "test"); err == nil || !strings.Contains(err.Error(), "a/prod, dev") {
		t.Errorf("unknown context: %v", err)
	}
	write("")
	cs, err = Load(path, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Get(""); err == nil || !strings.Contains(err.Error(), "cluster is required") {
		t.Errorf("no current context: %v", err)
	}
}
