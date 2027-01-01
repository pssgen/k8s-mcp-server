package kube

import (
	"strings"
	"testing"
)

func TestRedactMasksCredentials(t *testing.T) {
	const secret = "hunter2hunter2"
	for _, in := range []string{
		"DB_PASSWORD=" + secret,
		"DB_PASS=" + secret,
		"REDIS_PASS: " + secret,
		`{"dbPass":"` + secret + `"}`,
		"PGPASS=" + secret,
		"app --password " + secret + " --port 80",
		"exec app --db-pass '" + secret + " x' && run",
		`sh -c "app --api-key \"` + secret + `\""`,
		"app -token " + secret,
		`{"password": "` + secret + `"}`,
		`{\"api_key\":\"` + secret + `\"}`,
		"Authorization: Bearer " + secret,
		"authorization=Basic " + secret,
		"postgres://app:" + secret + "@db:5432/x",
		"redis://:" + secret + "@cache",
		"aws_secret_access_key = " + secret,
		"token: '" + secret + " with spaces'",
		"-----BEGIN RSA PRIVATE KEY-----\n" + secret + "\n-----END RSA PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n" + secret,
	} {
		if got := Redact(in); strings.Contains(got, secret) || !strings.Contains(got, redacted) {
			t.Errorf("Redact(%q) = %q", in, got)
		}
	}
	for _, in := range []string{"AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz0123"} {
		if got := Redact("found " + in); got != "found "+redacted {
			t.Errorf("Redact(%q) = %q", in, got)
		}
	}
}

func TestRedactKeepsDiagnosticText(t *testing.T) {
	for _, in := range []string{
		`secret "db-creds" not found`,
		`couldn't find key password in Secret default/app`,
		"max_tokens=500 elapsed=3s",
		"GET http://api:8080/v1 200",
		"pass: 12 fail: 3",
		"unknown flag: --password",
		"app --token-ttl 30 --port 80",
		"dial tcp 10.0.0.1:5432: connect: connection refused",
	} {
		if got := Redact(in); got != in {
			t.Errorf("Redact(%q) changed it to %q", in, got)
		}
	}
}

func TestRedactEnvAndArgs(t *testing.T) {
	if got := RedactEnv("SIGNING_KEY", "abc"); got != redacted {
		t.Errorf("SIGNING_KEY = %q", got)
	}
	for _, name := range []string{"DB_PASS", "REDIS_PASS", "dbPass", "PGPASS"} {
		if got := RedactEnv(name, "abc"); got != redacted {
			t.Errorf("%s = %q", name, got)
		}
	}
	if got := RedactEnv("LOG_LEVEL", "debug"); got != "debug" {
		t.Errorf("LOG_LEVEL = %q", got)
	}
	if got := RedactEnv("DATABASE_URL", "pg://u:p4ss@h/d"); strings.Contains(got, "p4ss") {
		t.Errorf("DATABASE_URL = %q", got)
	}
	got := strings.Join(RedactArgs([]string{"--password", "x1", "--token=x2", "--port", "80"}), " ")
	if got != "--password [REDACTED] --token=[REDACTED] --port 80" {
		t.Errorf("args = %q", got)
	}
}

func TestReadTail(t *testing.T) {
	got, truncated, err := readTail(strings.NewReader("a\nb\n"), 100, 1000)
	if got != "a\nb\n" || truncated || err != nil {
		t.Errorf("short: %q %v %v", got, truncated, err)
	}
	got, truncated, _ = readTail(strings.NewReader(strings.Repeat("old line\n", 50000)+"newest\n"), 100, 1<<20)
	if !truncated || len(got) > 100 || !strings.HasSuffix(got, "newest\n") || !strings.HasPrefix(got, "old line\n") {
		t.Errorf("long: truncated=%v %q", truncated, got)
	}
}
