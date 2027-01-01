package diagnose

import (
	"fmt"
	"regexp"
	"strings"
)

// logPatterns recognizes common fatal errors in a container's last output.
// %s in the texts stands for the first captured group.
var logPatterns = []struct {
	match        *regexp.Regexp
	summary, fix string
}{
	{regexp.MustCompile(`(?i)(?:lookup ([\w.-]+)[^\n]*(?:no such host|server misbehaving|i/o timeout)|getaddrinfo (?:ENOTFOUND|EAI_AGAIN) ([\w.-]+)|could not translate host name "([^"]+)"|bad address '([^']+)'|could not resolve host:? ([\w.-]+)|(?:temporary failure in name resolution|name or service not known))`),
		"Its log shows a failed DNS lookup of %s.", "Check that name: services resolve as service.namespace. If it is right, run diagnose_service on it, which also checks cluster DNS."},
	{regexp.MustCompile(`(?i)x509: (certificate has expired[^\n]{0,80}|certificate signed by unknown authority|certificate is [^\n]{0,80})`),
		"Its log shows a TLS failure: %s.", "Renew the certificate, trust its CA in the image, or use the host name the certificate was issued for."},
	{regexp.MustCompile(`(?i)(?:dial tcp ([\w.:\[\]-]+): (?:connect: )?connection refused|ECONNREFUSED ([\w.:]+)|connection to server at "([^"]+)"[^\n]*refused|connection refused)`),
		"Its log shows a refused connection to %s.", "Check that this dependency runs and listens there; diagnose_service can trace it."},
	{regexp.MustCompile(`(?i)(?:password authentication failed for user "?([\w.-]+)|access denied for user '?([\w.-]+)|authentication failed|invalid credentials)`),
		"Its log shows rejected credentials for %s.", "Check the credentials it is given against what the other side expects. This server cannot read Secrets."},
	{regexp.MustCompile(`(?i)(?:bind|listen)[^\n]*(?:address already in use|EADDRINUSE)[^\n]{0,10}?([\d.:]*\d)?`),
		"Its log says the address it listens on is already in use: %s.", "Two processes in the pod use the same port. Change one of them."},
	{regexp.MustCompile(`(?i)(?:(/[\w./-]+)'?: permission denied|permission denied[^\n]{0,20}'(/[\w./-]+)')`),
		"Its log shows a file permission problem on %s.", "Check runAsUser, fsGroup and readOnlyRootFilesystem in the securityContext against the file's owner."},
	{regexp.MustCompile(`(?i)(?:(/[\w./-]+)'?: no such file or directory|no such file or directory[^\n]{0,20}'(/[\w./-]+)')`),
		"Its log says a file is missing: %s.", "Check that the image contains it, or that the volume or ConfigMap that should provide it is mounted there."},
	{regexp.MustCompile(`(java\.lang\.OutOfMemoryError[^\n]{0,60}|JavaScript heap out of memory)`),
		"Its log says the runtime ran out of heap: %s.", "Raise the heap setting together with the memory limit, or look for a leak."},
	{regexp.MustCompile(`(?i)(?:missing|required|undefined|not set)[^\n]{0,40}\b(?:environment variable|env(?:ironment)? var)s?:?\s*"?([A-Z][A-Z0-9_]+)?|(?:environment variable|env var)s? "?([A-Z][A-Z0-9_]+)"?[^\n]{0,20}(?:missing|required|not set|undefined)`),
		"Its log says a required environment variable is missing: %s.", "Set it in the pod template, or correct the ConfigMap or Secret it comes from."},
}

// explainLog looks for a known error, preferring the last one printed.
func explainLog(log string) (hint, fix string) {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	for i := len(lines) - 1; i >= max(0, len(lines)-20); i-- {
		for _, p := range logPatterns {
			m := p.match.FindStringSubmatch(lines[i])
			if m == nil {
				continue
			}
			what := ""
			for _, g := range m[1:] {
				if g != "" {
					what = g
				}
			}
			if what == "" {
				what = "an unnamed target"
			}
			return fmt.Sprintf(p.summary, what), p.fix
		}
	}
	return "", ""
}
