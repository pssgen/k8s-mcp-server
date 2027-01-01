package kube

import (
	"regexp"
	"strings"
)

const (
	redacted = "[REDACTED]"

	credentialWord = `password|passwd|passphrase|pwd|secret|token|credentials?|authorization|(?:api|access|secret|private|signing|encryption)[_-]?key`
	quoted         = `"[^"\n]*"|'[^'\n]*'|\\"[^"\n]*\\"`
)

var (
	pemBlock  = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	authToken = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	jwt       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`)
	knownKeys = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,})`)
	urlCreds  = regexp.MustCompile(`(://[^/\s:@"']*):[^/\s@"']+@`)
	// PASSWORD=x, "password": "x" and similar. A bare "pass" is left alone
	// because test output such as "pass: 12" is useful.
	keyValue = regexp.MustCompile(`(?i)([\w.-]*(?:` + credentialWord + `|[_.-]pass|(?-i:[a-z]Pass|[A-Z]PASS))(?:\\?["'])?\s*[:=]\s*)` +
		`(?:` + quoted + `|[^\s,;&"'}\\]+)`)
	// --password x, as found inside "sh -c" strings.
	flagValue = regexp.MustCompile(`(?i)((?:^|[^\w-])--?[\w.-]*(?:` + credentialWord + `|pass)\s+)` +
		`(?:` + quoted + `|[^\s"';&|\\-][^\s"';&|\\]*)`)

	sensitiveName = regexp.MustCompile(`(?i)(?:passw(?:or)?d|pass$|passphrase|pwd|secret|token|credential|authorization|dsn|connection_?string|(?:^|[_.-])key$|(?:api|access|private|signing|encryption)[_-]?key)`)
)

// Redact masks likely credentials in free text. It is best effort: it cannot
// recognize a secret that carries no marker.
func Redact(s string) string {
	s = pemBlock.ReplaceAllString(s, redacted)
	s = authToken.ReplaceAllString(s, redacted)
	s = jwt.ReplaceAllString(s, redacted)
	s = knownKeys.ReplaceAllString(s, redacted)
	s = urlCreds.ReplaceAllString(s, "${1}:"+redacted+"@")
	s = flagValue.ReplaceAllString(s, "${1}"+redacted)
	return keyValue.ReplaceAllString(s, "${1}"+redacted)
}

// RedactEnv masks an environment variable's literal value.
func RedactEnv(name, value string) string {
	if value != "" && sensitiveName.MatchString(name) {
		return redacted
	}
	return Redact(value)
}

// RedactArgs masks credentials in a command line, including the
// "--password value" form that spans two arguments.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	maskNext := false
	for i, a := range args {
		isFlag := strings.HasPrefix(a, "-")
		switch {
		case maskNext && !isFlag:
			out[i] = redacted
			maskNext = false
		default:
			out[i] = Redact(a)
			maskNext = isFlag && !strings.Contains(a, "=") && sensitiveName.MatchString(strings.TrimLeft(a, "-"))
		}
	}
	return out
}
