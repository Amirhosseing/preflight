package preflight

import (
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// CheckOAuth2ProxyFile validates either a TOML legacy config file or an alpha
// YAML config file.
func CheckOAuth2ProxyFile(src FileSource) ([]Finding, error) {
	ext := strings.ToLower(src.File[strings.LastIndex(src.File, ".")+1:])
	if ext == "yaml" || ext == "yml" {
		return checkOAuth2ProxyAlpha(src)
	}
	return checkOAuth2ProxyTOML(src)
}

func checkOAuth2ProxyTOML(src FileSource) ([]Finding, error) {
	var parsed map[string]any
	if _, err := toml.Decode(string(src.Raw), &parsed); err != nil {
		return nil, fmt.Errorf("parse %s: %w", src.File, err)
	}
	env := Env{
		File:   src.File,
		Dir:    src.Dir,
		Values: map[string]string{},
		Lines:  map[string]int{},
	}
	for key, raw := range parsed {
		value, ok := tomlScalarOrList(raw)
		if !ok {
			continue
		}
		env.Values[opEnvKeyFromConfig(key)] = value
	}
	return CheckOAuth2Proxy(env), nil
}

func opEnvKeyFromConfig(key string) string {
	upper := strings.ToUpper(strings.ReplaceAll(key, "-", "_"))
	if strings.HasPrefix(upper, "OAUTH2_PROXY_") {
		return upper
	}
	return "OAUTH2_PROXY_" + upper
}

func tomlScalarOrList(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.String:
		return rv.String(), true
	case reflect.Bool:
		return strconv.FormatBool(rv.Bool()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(rv.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(rv.Uint(), 10), true
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(rv.Float(), 'f', -1, 64), true
	case reflect.Slice, reflect.Array:
		parts := make([]string, 0, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			item, ok := tomlScalarOrList(rv.Index(i).Interface())
			if ok {
				parts = append(parts, item)
			}
		}
		return strings.Join(parts, ","), true
	default:
		return "", false
	}
}

func checkOAuth2ProxyAlpha(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	add := func(id string, sev Severity, msg, fix string) {
		findings = append(findings, fileFinding(oauth2ProxyRules, src, id, sev, msg, fix))
	}

	if rawProviders, ok := yamlGet(root, "providers"); ok && rawProviders != nil {
		providers, _ := yamlList(rawProviders)
		if len(providers) == 0 {
			add("oauth2-proxy/provider", SeverityError,
				"at least one provider has to be defined",
				"add a provider entry under providers")
		}
		ids := map[string]bool{}
		for i, rawProvider := range providers {
			p, ok := yamlMap(rawProvider)
			if !ok {
				add("oauth2-proxy/provider", SeverityError,
					fmt.Sprintf("providers[%d] must be a mapping", i),
					"configure each provider as a YAML mapping")
				continue
			}
			id, _ := yamlOptionalString(p, "id")
			if id == "" {
				add("oauth2-proxy/provider", SeverityError,
					fmt.Sprintf("provider #%d has an empty id", i+1),
					"set a unique id on every provider")
			} else if ids[id] {
				add("oauth2-proxy/provider", SeverityError,
					fmt.Sprintf("multiple providers found with id %s", id),
					"give every provider a unique id")
			}
			ids[id] = true
			providerType, _ := yamlOptionalString(p, "provider")
			if providerType == "google" && id == "" {
				providerType = "google"
			}
			providerTypeOK := opSupportedProviders[providerType]
			if !providerTypeOK {
				add("oauth2-proxy/provider", SeverityError,
					fmt.Sprintf("unknown provider type %q", providerType),
					"set provider to a supported provider type such as google, github or oidc")
			}
			if clientID, _ := yamlOptionalString(p, "clientID"); clientID == "" {
				add("oauth2-proxy/client-credentials", SeverityError,
					"provider missing setting: client-id",
					"set clientID on the provider")
			}
			requiresSecret := true
			if providerType == "login.gov" {
				requiresSecret = false
			}
			if providerType == "entra-id" {
				if fed, ok := yamlOptionalBool(p, "microsoftEntraIDConfig", "federatedTokenAuth"); ok && fed {
					requiresSecret = false
				}
			}
			if requiresSecret {
				secret, hasSecret := yamlOptionalString(p, "clientSecret")
				secretFile, hasFile := yamlOptionalString(p, "clientSecretFile")
				if (!hasSecret || secret == "") && (!hasFile || secretFile == "") {
					add("oauth2-proxy/client-credentials", SeverityError,
						"missing setting: client-secret or client-secret-file",
						"set clientSecret or clientSecretFile on the provider")
				} else if (!hasSecret || secret == "") && hasFile {
					if _, err := os.ReadFile(resolveRelative(src.Dir, secretFile)); err != nil {
						add("oauth2-proxy/client-credentials", SeverityError,
							"could not read client secret file: "+secretFile,
							"make clientSecretFile point at a readable file")
					}
				}
			}
			if algsRaw, ok := yamlGet(p, "oidcConfig", "enabledSigningAlgs"); ok && algsRaw != nil {
				for _, alg := range yamlStringList(algsRaw) {
					if !opSupportedSigningAlgs[alg] {
						add("oauth2-proxy/provider", SeverityError,
							fmt.Sprintf("provider has invalid EnabledSigningAlgs entry %q", alg),
							"use supported JOSE algorithms such as RS256, ES256 or EdDSA")
					}
				}
			}
			if providerTypeOK && opOIDCProviders[providerType] {
				issuer, _ := yamlOptionalString(p, "oidcConfig", "issuerURL")
				skipDiscovery, _ := yamlOptionalBool(p, "oidcConfig", "skipDiscovery")
				if issuer == "" && !skipDiscovery {
					add("oauth2-proxy/provider", SeverityError,
						fmt.Sprintf("provider %q requires oidcConfig.issuerURL when OIDC discovery is enabled", providerType),
						"set oidcConfig.issuerURL or configure skipDiscovery with explicit endpoints")
				}
				if skipDiscovery {
					login, _ := yamlOptionalString(p, "loginURL")
					redeem, _ := yamlOptionalString(p, "redeemURL")
					if login == "" || redeem == "" {
						add("oauth2-proxy/provider", SeverityError,
							fmt.Sprintf("provider %q with skipDiscovery needs loginURL and redeemURL", providerType),
							"set loginURL and redeemURL on the provider")
					}
				}
			}
		}
	}

	if rawUpstreams, ok := yamlGet(root, "upstreamConfig", "upstreams"); ok && rawUpstreams != nil {
		upstreams, _ := yamlList(rawUpstreams)
		ids, paths := map[string]bool{}, map[string]bool{}
		for i, rawUpstream := range upstreams {
			u, ok := yamlMap(rawUpstream)
			if !ok {
				add("oauth2-proxy/upstreams", SeverityError,
					fmt.Sprintf("upstreamConfig.upstreams[%d] must be a mapping", i),
					"configure each upstream as a YAML mapping")
				continue
			}
			id, _ := yamlOptionalString(u, "id")
			path, _ := yamlOptionalString(u, "path")
			if id == "" {
				add("oauth2-proxy/upstreams", SeverityError,
					fmt.Sprintf("upstream #%d has an empty id", i+1),
					"set a unique id on every upstream")
			} else if ids[id] {
				add("oauth2-proxy/upstreams", SeverityError,
					fmt.Sprintf("multiple upstreams found with id %q", id),
					"give every upstream a unique id")
			}
			ids[id] = true
			if path == "" {
				add("oauth2-proxy/upstreams", SeverityError,
					fmt.Sprintf("upstream %q has an empty path", id),
					"set path on every upstream")
			} else if paths[path] {
				add("oauth2-proxy/upstreams", SeverityError,
					fmt.Sprintf("multiple upstreams found with path %q", path),
					"give every upstream a unique path")
			}
			paths[path] = true
			static, _ := yamlOptionalBool(u, "static")
			uri, _ := yamlOptionalString(u, "uri")
			if !static {
				if _, hasStaticCode := yamlGet(u, "staticCode"); hasStaticCode {
					add("oauth2-proxy/upstreams", SeverityError,
						fmt.Sprintf("upstream %q has staticCode but is not a static upstream", id),
						"set static: true or remove staticCode")
				}
				if uri == "" {
					add("oauth2-proxy/upstreams", SeverityError,
						fmt.Sprintf("upstream %q has an empty uri", id),
						"set uri on every non-static upstream")
				} else if uu, err := url.Parse(uri); err != nil {
					add("oauth2-proxy/upstreams", SeverityError,
						fmt.Sprintf("upstream %q has invalid uri: %v", id, err),
						"use a valid upstream URL")
				} else {
					switch uu.Scheme {
					case "http", "https", "file", "unix":
					default:
						add("oauth2-proxy/upstreams", SeverityError,
							fmt.Sprintf("upstream %q has invalid scheme: %q", id, uu.Scheme),
							"use http, https, file or unix")
					}
				}
			} else if uri != "" {
				add("oauth2-proxy/upstreams", SeverityError,
					fmt.Sprintf("upstream %q has uri but is a static upstream", id),
					"remove uri from the static upstream")
			}
		}
	}

	minimal := opBool(EnvFromProcess(), opSessionMinimal, false)
	if b, ok := yamlOptionalBool(root, "session", "cookie", "minimal"); ok {
		minimal = minimal || b
	}
	if minimal {
		for _, listKey := range []string{"injectRequestHeaders", "injectResponseHeaders"} {
			rawHeaders, ok := yamlGet(root, listKey)
			if !ok || rawHeaders == nil {
				continue
			}
			headers, _ := yamlList(rawHeaders)
			for _, rawHeader := range headers {
				header, _ := yamlMap(rawHeader)
				values, _ := yamlGet(header, "values")
				valueList, _ := yamlList(values)
				for _, rawValue := range valueList {
					valueMap, _ := yamlMap(rawValue)
					claim, _ := yamlOptionalString(valueMap, "claimSource", "claim")
					if claim == "access_token" || claim == "id_token" {
						add("oauth2-proxy/session-cookie", SeverityError,
							fmt.Sprintf("claim %s in %s requires oauth tokens in sessions; session_cookie_minimal cannot be set", claim, listKey),
							"disable session_cookie_minimal or remove the token claim header")
					}
				}
			}
		}
	}

	findings = append(findings, checkOAuth2AlphaServerTLS(src, root, "server")...)
	findings = append(findings, checkOAuth2AlphaServerTLS(src, root, "metricsServer")...)
	return findings, nil
}

func checkOAuth2AlphaServerTLS(src FileSource, root map[string]any, section string) []Finding {
	rawServer, ok := yamlGet(root, section)
	if !ok || rawServer == nil {
		return nil
	}
	server, ok := yamlMap(rawServer)
	if !ok {
		return nil
	}
	var findings []Finding
	add := func(sev Severity, msg, fix string) {
		findings = append(findings, fileFinding(oauth2ProxyRules, src, "oauth2-proxy/tls", sev, msg, fix))
	}
	secureAddr, _ := yamlOptionalString(server, "secureBindAddress")
	tlsRaw, hasTLS := yamlGet(server, "tls")
	if !hasTLS || tlsRaw == nil {
		if secureAddr != "" && secureAddr != "-" {
			add(SeverityError, section+".secureBindAddress is set but no TLS configuration is provided: no TLS config provided",
				"add a tls section with cert and key, or disable the secure bind address")
		}
		return findings
	}
	tlsMap, ok := yamlMap(tlsRaw)
	if !ok {
		return findings
	}
	checkSource := func(name string) {
		raw, ok := yamlGet(tlsMap, name)
		if !ok || raw == nil {
			add(SeverityError, fmt.Sprintf("%s.tls.%s is missing", section, name), "set both cert and key secret sources")
			return
		}
		source, ok := yamlMap(raw)
		if !ok {
			add(SeverityError, fmt.Sprintf("%s.tls.%s must be a secret source mapping", section, name), "use value, fromEnv or fromFile")
			return
		}
		_, hasValue := yamlGet(source, "value")
		fromEnv, hasEnv := yamlOptionalString(source, "fromEnv")
		fromFile, hasFile := yamlOptionalString(source, "fromFile")
		count := 0
		if hasValue {
			count++
		}
		if hasEnv && fromEnv != "" {
			count++
		}
		if hasFile && fromFile != "" {
			count++
		}
		if count != 1 {
			add(SeverityError, fmt.Sprintf("%s.tls.%s secret source must specify exactly one of value, fromEnv or fromFile", section, name),
				"set exactly one secret source field")
			return
		}
		if hasFile && fromFile != "" {
			if _, err := os.ReadFile(resolveRelative(src.Dir, fromFile)); err != nil {
				add(SeverityError, fmt.Sprintf("%s.tls.%s fromFile could not be read: %s", section, name, fromFile),
					"make the TLS file path readable")
			}
		}
		if hasEnv && fromEnv != "" && os.Getenv(fromEnv) == "" {
			add(SeverityError, fmt.Sprintf("%s.tls.%s fromEnv refers to unset/empty environment variable %s", section, name, fromEnv),
				"export the environment variable or use fromFile")
		}
	}
	checkSource("cert")
	checkSource("key")
	if minVersion, ok := yamlOptionalString(tlsMap, "minVersion"); ok && minVersion != "" {
		if minVersion != "TLS1.2" && minVersion != "TLS1.3" {
			add(SeverityError, fmt.Sprintf("%s.tls.minVersion %q is not supported", section, minVersion),
				"use TLS1.2 or TLS1.3")
		}
	}
	if rawSuites, ok := yamlGet(tlsMap, "cipherSuites"); ok && rawSuites != nil {
		for _, suite := range yamlStringList(rawSuites) {
			if !opCipherSuiteNames[suite] {
				add(SeverityError, fmt.Sprintf("%s.tls.cipherSuites unknown TLS cipher suite name %q", section, suite),
					"use cipher suite names from Go's crypto/tls package")
			}
		}
	}
	return findings
}
