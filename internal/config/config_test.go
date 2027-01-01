package config

import (
	"io"
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{"defaults", nil, false},
		{"remediation without namespaces", []string{"--enable-remediation"}, true},
		{"remediation with blank namespaces", []string{"--enable-remediation", "--remediation-namespaces= , "}, true},
		{"namespaces without remediation", []string{"--remediation-namespaces=app"}, true},
		{"kube-system", []string{"--enable-remediation", "--remediation-namespaces=app,kube-system"}, true},
		{"wildcard", []string{"--enable-remediation", "--remediation-namespaces=*"}, true},
		{"valid remediation", []string{"--enable-remediation", "--remediation-namespaces=app"}, false},
		{"stray argument", []string{"oops"}, true},
		{"zero max replicas", []string{"--max-replicas=0"}, true},
		{"zero timeout", []string{"--request-timeout=0s"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.args, io.Discard)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestReadOnlyByDefaultAndNamespacesTrimmed(t *testing.T) {
	c, err := Parse(nil, io.Discard)
	if err != nil || c.EnableRemediation {
		t.Fatalf("default config must be read-only: %+v, %v", c, err)
	}
	c, err = Parse([]string{"--enable-remediation", "--remediation-namespaces= a, b ,a"}, io.Discard)
	if err != nil || !slices.Equal(c.RemediationNamespaces, []string{"a", "b"}) {
		t.Fatalf("got %v, %v", c.RemediationNamespaces, err)
	}
}
