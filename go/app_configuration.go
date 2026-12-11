/*
 * Open Identity Certification with OpenID Connect (OIDC²)
 *
 * Authorization Server middleware for requesting Identity Certification Tokens (ICT).
 *
 * API version: 0.2.0
 * Contact: mail@jonasprimbs.de
 */
package oidc2middleware

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
)

type AppConfiguration struct {
	KeyFile                 string
	KeyID                   string
	Issuer                  string
	IntrospectionEndpoint   string
	UserInfoEndpoint        string
	TokenEndpoint           string
	Algorithm               string
	TokenPeriod             int
	Port                    int
	Listeners               []string
	AthCtx                  map[string][]string
	ServiceClients          []string
	ICTAudiences            map[string][]string
	ServerInstanceIDs       map[string]string
	ServerInstanceAllowlist map[string][]string
}

var Configuration *AppConfiguration

func LoadConfigurationFromEnv() (*AppConfiguration, error) {
	// Ensure that required parameters are set
	keyFile := os.Getenv("KEY_FILE")
	if keyFile == "" {
		return nil, errors.New("KEY_FILE environment variable is required")
	}
	keyID := os.Getenv("KEY_ID")
	if keyID == "" {
		return nil, errors.New("KEY_ID environment variable is required")
	}

	// Validate algorithm
	algorithm := getEnvOrDefault("ALG", "RS256")
	if !isValidAlgorithm(algorithm) {
		return nil, errors.New("invalid algorithm: " + algorithm + ". must be one of: ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512, EdDSA")
	}

	// Validate token period
	tokenPeriod := getEnvAsInt("TOKEN_PERIOD", 300)
	if !isValidTokenPeriod(tokenPeriod) {
		return nil, errors.New("invalid token period: " + strconv.Itoa(tokenPeriod) + ". must be greater than 0")
	}

	// Validate port
	port := getEnvAsInt("PORT", 8080)
	if !isValidPort(port) {
		return nil, errors.New("invalid port number: " + strconv.Itoa(port) + ". must be between 1 and 65535")
	}

	// Read issuer and endpoints from environment variables
	issuer := os.Getenv("ISSUER")
	introspectionEndpoint := os.Getenv("INTROSPECTION_ENDPOINT")
	userInfoEndpoint := os.Getenv("USERINFO_ENDPOINT")
	tokenEndpoint := os.Getenv("TOKEN_ENDPOINT")

	// Discover endpoints if not configured
	if introspectionEndpoint == "" || userInfoEndpoint == "" || tokenEndpoint == "" {
		discoveryDocument, err := discoverEndpoints(issuer)
		if err != nil {
			return nil, err
		}

		// Override endpoints with discovered values if they were not set in the environment
		if introspectionEndpoint == "" {
			introspectionEndpoint = discoveryDocument.IntrospectionEndpoint
		}
		if userInfoEndpoint == "" {
			userInfoEndpoint = discoveryDocument.UserInfoEndpoint
		}
		if tokenEndpoint == "" {
			tokenEndpoint = discoveryDocument.TokenEndpoint
		}
	}

	athCtx, err := parseAthCtx(os.Getenv("ATH_CTX"))
	if err != nil {
		return nil, err
	}
	serviceClients, err := parseStringList(os.Getenv("SERVICE_CLIENTS"))
	if err != nil {
		return nil, err
	}
	ictAudiences, err := parseNamedStringListMap(os.Getenv("ICT_AUDIENCES"), "ICT_AUDIENCES")
	if err != nil {
		return nil, err
	}
	serverInstanceIDs, err := parseStringMap(os.Getenv("SERVER_INSTANCE_IDS"), "SERVER_INSTANCE_IDS")
	if err != nil {
		return nil, err
	}
	serverInstanceAllowlist, err := parseNamedStringListMap(os.Getenv("SERVER_INSTANCE_ALLOWLIST"), "SERVER_INSTANCE_ALLOWLIST")
	if err != nil {
		return nil, err
	}

	return &AppConfiguration{
		KeyFile:                 keyFile,
		KeyID:                   keyID,
		Issuer:                  issuer,
		IntrospectionEndpoint:   introspectionEndpoint,
		UserInfoEndpoint:        userInfoEndpoint,
		TokenEndpoint:           tokenEndpoint,
		Algorithm:               algorithm,
		TokenPeriod:             tokenPeriod,
		Port:                    port,
		Listeners:               parseListeners(getEnvOrDefault("HOSTS", "0.0.0.0")),
		AthCtx:                  athCtx,
		ServiceClients:          serviceClients,
		ICTAudiences:            ictAudiences,
		ServerInstanceIDs:       serverInstanceIDs,
		ServerInstanceAllowlist: serverInstanceAllowlist,
	}, nil
}

func parseAthCtx(raw string) (map[string][]string, error) {
	return parseNamedStringListMap(raw, "ATH_CTX")
}

func parseNamedStringListMap(raw, name string) (map[string][]string, error) {
	parsed, err := parseStringListMap(raw)
	if err != nil {
		return nil, errors.New("invalid " + name + ": must be a JSON object mapping strings to string arrays")
	}
	return parsed, nil
}

func parseStringListMap(raw string) (map[string][]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var parsed map[string][]string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, errors.New("must be a JSON object mapping strings to string arrays")
	}
	return parsed, nil
}

func parseStringList(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var parsed []string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, errors.New("invalid SERVICE_CLIENTS: must be a JSON array of strings")
	}
	out := make([]string, 0, len(parsed))
	for _, item := range parsed {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out, nil
}

func parseStringMap(raw, name string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, errors.New("invalid " + name + ": must be a JSON object mapping strings to strings")
	}
	return parsed, nil
}

func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	valueStr := os.Getenv(key)
	if value, err := strconv.Atoi(valueStr); err == nil {
		return value
	}
	return defaultValue
}

func isValidAlgorithm(alg string) bool {
	validAlgorithms := []string{"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"}
	return slices.Contains(validAlgorithms, alg)
}

func isValidPort(port int) bool {
	return port > 0 && port <= 65535
}

func isValidTokenPeriod(period int) bool {
	return period > 0
}

func parseListeners(hostsStr string) []string {
	if hostsStr == "" {
		return []string{
			"0.0.0.0",
		}
	}

	listeners := strings.Split(hostsStr, ",")
	validListeners := []string{}

	for _, listener := range listeners {
		listener = strings.TrimSpace(listener)
		if isValidCIDR(listener) || net.ParseIP(listener) != nil {
			validListeners = append(validListeners, listener)
		}
	}

	return validListeners
}

func isValidCIDR(cidr string) bool {
	_, _, err := net.ParseCIDR(cidr)
	return err == nil
}
