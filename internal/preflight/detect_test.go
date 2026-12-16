package preflight

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectFixtures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		adapter string
		file    string
	}{
		{"authentik", "valid.env"},
		{"dex", "valid.yaml"},
		{"zitadel", "valid.env"},
		{"goiabada", "valid.env"},
		{"vaultwarden", "valid.env"},
		{"keycloak", "valid.env"},
		{"authelia", "valid.yaml"},
		{"vault", "valid.hcl"},
		{"openbao", "valid.hcl"},
		{"tetragon", "valid.yaml"},
		{"falco", "valid.yaml"},
		{"trivy", "valid.yaml"},
		{"crowdsec", "valid.yaml"},
		{"oauth2-proxy", "valid.env"},
		{"oauth2-proxy", "valid.toml"},
		{"oauth2-proxy", "valid.alpha.yaml"},
	}
	for _, tc := range cases {
		path := filepath.Join("..", "..", "testdata", "fixtures", tc.adapter, tc.file)
		dets, err := Detect(path, false)
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.adapter, tc.file, err)
		}
		if len(dets) != 1 || dets[0].Adapter != tc.adapter {
			t.Fatalf("%s/%s detections=%+v", tc.adapter, tc.file, dets)
		}
	}
}

func TestDetectDirectoryAndRunAuto(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	goiabada, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "goiabada", "valid.env"))
	if err != nil {
		t.Fatal(err)
	}
	authelia, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "authelia", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "goiabada.env"), goiabada, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "authelia"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "authelia", "configuration.yml"), authelia, 0o600); err != nil {
		t.Fatal(err)
	}
	dets, err := Detect(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 2 || dets[0].Adapter != "authelia" || dets[1].Adapter != "goiabada" {
		t.Fatalf("detections=%+v", dets)
	}
	report, names, err := RunAuto(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if report.Adapter != "auto" || len(report.Findings) != 0 {
		t.Fatalf("report=%+v", report)
	}
	if len(names) != 2 || names[0] != "authelia" || names[1] != "goiabada" {
		t.Fatalf("names=%v", names)
	}
}

func TestDetectMultiAdapterEnvFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), ".env")
	content := "DOMAIN=https://vault.example.com\nKC_HOSTNAME=https://kc.example.com\nGOIABADA_AUTHSERVER_BASEURL=https://auth.example.com\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	dets, err := Detect(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 3 {
		t.Fatalf("dets=%+v, want three adapters", dets)
	}
	want := []string{"goiabada", "keycloak", "vaultwarden"}
	for i, w := range want {
		if dets[i].Adapter != w || dets[i].Path != path {
			t.Fatalf("dets[%d]=%+v, want adapter %s", i, dets[i], w)
		}
	}
	_, names, err := RunAuto(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 3 || names[0] != "goiabada" || names[1] != "keycloak" || names[2] != "vaultwarden" {
		t.Fatalf("names=%v", names)
	}
}

func TestDetectMultiDocumentAndKubernetesYAML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	multi := filepath.Join(dir, "bundle.yaml")
	multiContent := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: unrelated\ndata:\n  readme: hello\n---\nissuer: https://dex.example.com\nstorage:\n  type: memory\nweb:\n  http: 0.0.0.0:5556\n"
	if err := os.WriteFile(multi, []byte(multiContent), 0o600); err != nil {
		t.Fatal(err)
	}
	dets, err := Detect(multi, false)
	if err != nil || len(dets) != 1 || dets[0].Adapter != "dex" {
		t.Fatalf("multi-document detections=%+v err=%v", dets, err)
	}

	cm := filepath.Join(dir, "configmap.yaml")
	cmContent := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: falco-config\ndata:\n  falco.yaml: |\n    engine:\n      kind: modern_ebpf\n    rules_files:\n      - /etc/falco/falco_rules.yaml\n"
	if err := os.WriteFile(cm, []byte(cmContent), 0o600); err != nil {
		t.Fatal(err)
	}
	dets, err = Detect(cm, false)
	if err != nil || len(dets) != 1 || dets[0].Adapter != "falco" {
		t.Fatalf("ConfigMap detections=%+v err=%v", dets, err)
	}
}

func TestDetectEnvExampleFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), ".env.example")
	content := "DOMAIN=https://vault.example.com\nADMIN_TOKEN=plaintext\nSIGNUPS_ALLOWED=false\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	dets, err := Detect(path, false)
	if err != nil || len(dets) != 1 || dets[0].Adapter != "vaultwarden" {
		t.Fatalf("env.example detections=%+v err=%v", dets, err)
	}
}

func TestDetectUnknownFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Detect(path, false); err == nil {
		t.Fatal("expected detection error")
	}
}

func TestDetectEnvironment(t *testing.T) {
	t.Parallel()
	env := Env{Values: map[string]string{
		"GOIABADA_AUTHSERVER_BASEURL": "https://auth.example.com",
		"KC_HOSTNAME":                 "https://kc.example.com",
		"OAUTH2_PROXY_CLIENT_ID":      "client",
		"DOMAIN":                      "https://vault.example.com",
	}}
	dets := detectEnvAdapters(env)
	if len(dets) != 4 {
		t.Fatalf("dets=%+v, want four", dets)
	}
}
