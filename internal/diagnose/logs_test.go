package diagnose

import (
	"strings"
	"testing"
)

func TestExplainLog(t *testing.T) {
	for line, want := range map[string]string{
		"dial tcp: lookup db.shop on 10.96.0.10:53: no such host":                          "DNS lookup of db.shop",
		"Error: getaddrinfo ENOTFOUND redis":                                               "DNS lookup of redis",
		"wget: bad address 'nope.invalid'":                                                 "DNS lookup of nope.invalid",
		`could not translate host name "pg" to address: Name or service not known`:         "DNS lookup of pg",
		"socket.gaierror: [Errno -3] Temporary failure in name resolution":                 "DNS lookup of an unnamed target",
		"dial tcp 10.0.0.7:5432: connect: connection refused":                              "refused connection to 10.0.0.7:5432",
		"Error: connect ECONNREFUSED 127.0.0.1:6379":                                       "refused connection to 127.0.0.1:6379",
		"tls: failed to verify certificate: x509: certificate signed by unknown authority": "TLS failure: certificate signed by unknown authority",
		`FATAL: password authentication failed for user "app"`:                             "rejected credentials for app",
		"listen tcp :8080: bind: address already in use":                                   "already in use",
		"open /data/db.lock: permission denied":                                            "permission problem on /data/db.lock",
		"Error: EACCES: permission denied, open '/var/log/app.log'":                        "permission problem on /var/log/app.log",
		"open /etc/app/config.yaml: no such file or directory":                             "file is missing: /etc/app/config.yaml",
		"FileNotFoundError: [Errno 2] No such file or directory: '/app/x.json'":            "file is missing: /app/x.json",
		"Exception in thread main java.lang.OutOfMemoryError: Java heap space":             "ran out of heap",
		"missing required environment variable DATABASE_URL":                               "variable is missing: DATABASE_URL",
	} {
		hint, fix := explainLog("starting\n" + line + "\nbye")
		if !strings.Contains(hint, want) || fix == "" {
			t.Errorf("%q: got %q, want %q", line, hint, want)
		}
	}
	for _, line := range []string{"open /data/db for writing", "listening on :8080", "panic: nil map", ""} {
		if hint, _ := explainLog(line); hint != "" {
			t.Errorf("%q: unexpected hint %q", line, hint)
		}
	}
	if hint, _ := explainLog("open /a: no such file or directory\ndial tcp 1.2.3.4:1: connect: connection refused"); !strings.Contains(hint, "1.2.3.4:1") {
		t.Errorf("the last error must win: %q", hint)
	}
}
