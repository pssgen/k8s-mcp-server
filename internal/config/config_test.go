package config

import (
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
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
		{"kube-system of another context", []string{"--enable-remediation", "--remediation-namespaces=prod/kube-system"}, true},
		{"context without namespace", []string{"--enable-remediation", "--remediation-namespaces=prod/"}, true},
		{"valid remediation", []string{"--enable-remediation", "--remediation-namespaces=app"}, false},
		{"stray argument", []string{"oops"}, true},
		{"zero max replicas", []string{"--max-replicas=0"}, true},
		{"node actions alone", []string{"--enable-node-actions"}, true},
		{"image prefixes alone", []string{"--image-prefixes=ghcr.io/acme"}, true},
		{"image prefix with a tag", []string{"--enable-remediation", "--remediation-namespaces=app", "--image-prefixes=ghcr.io/acme/web:1"}, true},
		{"image prefix wildcard", []string{"--enable-remediation", "--remediation-namespaces=app", "--image-prefixes=*"}, true},
		{"everything", []string{"--enable-remediation", "--remediation-namespaces=app", "--enable-node-actions", "--image-prefixes=ghcr.io/acme,localhost:5000/x", "--watch-timeout=0"}, false},
		{"negative watch", []string{"--watch-timeout=-1s"}, true},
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

func TestUsageListsEveryFlag(t *testing.T) {
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	flags := regexp.MustCompile(`fs\.\w+Var\(&[\w.]+, "([\w-]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(flags) < 7 {
		t.Fatalf("found only %d flags", len(flags))
	}
	for _, f := range flags {
		if !strings.Contains(usage, "  --"+f[1]+" ") {
			t.Errorf("usage does not mention --%s", f[1])
		}
	}
}

func TestMayChange(t *testing.T) {
	const eks = "arn:aws:eks:eu-west-1:1:cluster/prod"
	c, err := Parse([]string{"--enable-remediation", "--remediation-namespaces=app," + eks + "/shop"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		cluster, ns string
		want        bool
	}{
		{"dev", "app", true},
		{eks, "app", false}, // a bare namespace covers the default cluster only
		{eks, "shop", true},
		{"dev", "shop", false},
		{"dev", "kube-system", false},
		{"dev", "", false},
	} {
		if got := c.MayChange(tt.cluster, "dev", tt.ns); got != tt.want {
			t.Errorf("MayChange(%s, %s) = %v", tt.cluster, tt.ns, got)
		}
	}
	c.EnableRemediation = false
	if c.MayChange("dev", "dev", "app") {
		t.Error("disabled remediation must not allow changes")
	}
	if err := c.CheckClusters(func(s string) bool { return s == "dev" }); err == nil {
		t.Error("an unknown context must be reported")
	}
}

func TestNodesNeedTheirOwnSwitch(t *testing.T) {
	c, err := Parse([]string{"--enable-remediation", "--remediation-namespaces=app,prod/app"}, io.Discard)
	if err != nil || c.MayChangeNodes("dev", "dev") {
		t.Errorf("remediation alone must not allow node changes (%v)", err)
	}
	c.EnableNodeActions = true
	if !c.MayChangeNodes("dev", "dev") || c.MayChangeNodes("prod", "dev") {
		t.Error("node changes must cover the default cluster, and only that")
	}
}
