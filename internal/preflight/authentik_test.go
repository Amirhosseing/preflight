package preflight

import "testing"

func TestAuthentikDynamicURIsAreAccepted(t *testing.T) {
	t.Parallel()
	secretKey := "kX9mQ2vR7pL4tN8wZ3sC6hF1jB5yD0gU2aE7iO4rT9qM3xV6nK1cW8sP5"
	env := Env{
		File: ".env",
		Values: map[string]string{
			akSecretKey:  "file:///run/secrets/authentik_secret_key",
			akPGPassword: "env://POSTGRES_PASSWORD",
			akWebBaseURL: "https://authentik.example.com",
		},
		Lines: map[string]int{},
	}
	if findings := CheckAuthentik(env); len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	env.Values[akSecretKey] = secretKey
	env.Values[akPGPassword] = "env://POSTGRES_PASSWORD"
	if findings := CheckAuthentik(env); len(findings) != 0 {
		t.Fatalf("unexpected findings with literal secret: %+v", findings)
	}
}

func TestAuthentikBootstrapRequiresBaseURL(t *testing.T) {
	t.Parallel()
	env := Env{
		File: ".env",
		Values: map[string]string{
			akSecretKey:      "kX9mQ2vR7pL4tN8wZ3sC6hF1jB5yD0gU2aE7iO4rT9qM3xV6nK1cW8sP5",
			akPGPassword:     "P8vQ2mZ7kL4xN9sT3wR6yB1cF5hJ0dG2",
			akBootstrapToken: "9f4c2e7a1b8d3f6c0a5e9d2b7c4f1a8e6d3b9c2f5a7e1d4b8c0f3a6e9d2b5c7f",
		},
		Lines: map[string]int{},
	}
	findings := CheckAuthentik(env)
	if len(findings) != 1 || findings[0].RuleID != "authentik/web-base-url" || findings[0].Severity != SeverityError {
		t.Fatalf("findings=%+v, want web-base-url error", findings)
	}
}
