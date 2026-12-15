package preflight

import "fmt"

// Adapter is one product's configuration checks.
type Adapter struct {
	Name  string
	Rules []Rule
	Check func(Env) []Finding
}

var adapters = map[string]Adapter{
	"goiabada": {
		Name:  "goiabada",
		Rules: GoiabadaRules(),
		Check: CheckGoiabada,
	},
	"vaultwarden": {
		Name:  "vaultwarden",
		Rules: VaultwardenRules(),
		Check: CheckVaultwarden,
	},
	"oauth2-proxy": {
		Name:  "oauth2-proxy",
		Rules: OAuth2ProxyRules(),
		Check: CheckOAuth2Proxy,
	},
}

// AdapterNames returns the adapters this build supports.
func AdapterNames() []string {
	return []string{"goiabada", "oauth2-proxy", "vaultwarden"}
}

// Rules returns the adapter's rule catalog.
func Rules(adapterName string) ([]Rule, error) {
	adapter, ok := adapters[adapterName]
	if !ok {
		return nil, fmt.Errorf("unknown adapter %q: use one of %v", adapterName, AdapterNames())
	}
	return adapter.Rules, nil
}

// Run loads the configuration and runs the adapter's checks.
func Run(adapterName, path string, fromEnv bool) (Report, error) {
	adapter, ok := adapters[adapterName]
	if !ok {
		return Report{}, fmt.Errorf("unknown adapter %q: use one of %v", adapterName, AdapterNames())
	}
	var env Env
	var err error
	if fromEnv {
		env = EnvFromProcess()
	} else {
		env, err = LoadEnv(path)
		if err != nil {
			return Report{}, err
		}
	}
	report := Report{
		Adapter:  adapter.Name,
		Path:     env.File,
		Findings: adapter.Check(env),
	}
	if report.Path == "" {
		report.Path = "(process environment)"
	}
	return report, nil
}
