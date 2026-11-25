/*
 * Local smoke test for client and server ICT exchange.
 *
 * Defaults match compose-ict-local.yaml. Override with environment variables:
 *
 *	KEYCLOAK_TOKEN_URL   http://localhost:18080/realms/oidc2/protocol/openid-connect/token
 *	ICT_EXCHANGE_URL     http://localhost:18082/
 *	JWKS_URL             http://localhost:18082/jwks
 *	EXPECTED_ISS         http://localhost:18080/realms/oidc2
 *	EXPECTED_ALG         ES256
 *	EXPECTED_KID         ict-dev-es256
 *	USER_CLIENT_ID       oidc2-client
 *	ICT_USERNAME         testuser
 *	ICT_PASSWORD         testuser
 *	EXPECTED_USER_SUB    a11ce000-0000-4000-8000-000000000004
 *	EXPECTED_NAME        Test User
 *	EXPECTED_EMAIL       testuser@localhost
 *	SERVICE_CLIENT_ID    kms
 *	SERVICE_CLIENT_SECRET kms-local-dev-secret
 *	CLIENT_AUD           kms
 *	SERVER_AUD           oidc2-client
 *	CTX                  kms
 *	SERVER_INSTANCE_ID   kms-rs-01
 *	ALT_SERVER_INSTANCE_ID server-instance-1
 *	ICT_SMOKE_WAIT_SECONDS 180
 */
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type smokeConfig struct {
	tokenURL      string
	exchangeURL   string
	jwksURL       string
	discoveryURL  string
	issuer        string
	alg           string
	kid           string
	userClient    string
	username      string
	password      string
	userSub       string
	name          string
	email         string
	serviceClient string
	serviceSecret string
	clientAud     string
	serverAud     string
	ctx           string
	instanceID    string
	altInstanceID string
	wait          time.Duration
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Fprintf(os.Stderr, "Usage: go run ./cmd/ict-smoke\n\nEnvironment defaults are the compose-ict-local stack. See the comment in main.go.\n")
		return
	}
	cfg := smokeConfig{
		tokenURL:      envOr("KEYCLOAK_TOKEN_URL", "http://localhost:18080/realms/oidc2/protocol/openid-connect/token"),
		exchangeURL:   envOr("ICT_EXCHANGE_URL", "http://localhost:18082/"),
		jwksURL:       envOr("JWKS_URL", "http://localhost:18082/jwks"),
		issuer:        envOr("EXPECTED_ISS", "http://localhost:18080/realms/oidc2"),
		alg:           envOr("EXPECTED_ALG", "ES256"),
		kid:           envOr("EXPECTED_KID", "ict-dev-es256"),
		userClient:    envOr("USER_CLIENT_ID", "oidc2-client"),
		username:      envOr("ICT_USERNAME", "testuser"),
		password:      envOr("ICT_PASSWORD", "testuser"),
		userSub:       envOr("EXPECTED_USER_SUB", "a11ce000-0000-4000-8000-000000000004"),
		name:          envOr("EXPECTED_NAME", "Test User"),
		email:         envOr("EXPECTED_EMAIL", "testuser@localhost"),
		serviceClient: envOr("SERVICE_CLIENT_ID", "kms"),
		serviceSecret: envOr("SERVICE_CLIENT_SECRET", "kms-local-dev-secret"),
		clientAud:     envOr("CLIENT_AUD", "kms"),
		serverAud:     envOr("SERVER_AUD", "oidc2-client"),
		ctx:           envOr("CTX", "kms"),
		instanceID:    envOr("SERVER_INSTANCE_ID", "kms-rs-01"),
		altInstanceID: envOr("ALT_SERVER_INSTANCE_ID", "server-instance-1"),
		wait:          waitDuration(),
	}
	cfg.discoveryURL = discoveryURL(cfg.tokenURL)
	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}
}

func run(cfg smokeConfig) error {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	fmt.Printf("waiting up to %s for Keycloak and the ICT middleware\n", cfg.wait)
	if err := waitReady(client, cfg.discoveryURL, cfg.wait); err != nil {
		return err
	}
	if err := waitReady(client, cfg.jwksURL, cfg.wait); err != nil {
		return err
	}
	jwks, err := fetchJSON(client, cfg.jwksURL)
	if err != nil {
		return err
	}

	userKey, userJWK, err := newP256("client-dpop-1")
	if err != nil {
		return err
	}
	fmt.Println("== user access token (direct access grant) ==")
	userTokens, err := postToken(client, cfg.tokenURL, url.Values{
		"grant_type": {"password"},
		"client_id":  {cfg.userClient},
		"username":   {cfg.username},
		"password":   {cfg.password},
		"scope":      {"openid profile email"},
	}, userKey, userJWK)
	if err != nil {
		return fmt.Errorf("user token: %w", err)
	}
	if userTokens.RefreshToken == "" {
		return fmt.Errorf("user token response has no refresh_token")
	}
	fmt.Println("== refresh token ==")
	if _, err := postToken(client, cfg.tokenURL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cfg.userClient},
		"refresh_token": {userTokens.RefreshToken},
	}, userKey, userJWK); err != nil {
		return fmt.Errorf("refresh: %w", err)
	}

	fmt.Println("== client ICT ==")
	clientRaw, err := exchange(client, cfg, userKey, userJWK, cfg.userClient, userTokens.AccessToken, cfg.clientAud, "")
	if err != nil {
		return fmt.Errorf("client ICT: %w", err)
	}
	clientHeader, clientClaims, err := printICT("client", clientRaw)
	if err != nil {
		return err
	}
	if err := verifyICT(clientRaw, jwks); err != nil {
		return fmt.Errorf("client ICT signature: %w", err)
	}

	serverKey, serverJWK, err := newP256("server-dpop-1")
	if err != nil {
		return err
	}
	fmt.Println("== service access token (client_credentials) ==")
	serviceTokens, err := postToken(client, cfg.tokenURL, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cfg.serviceClient},
		"client_secret": {cfg.serviceSecret},
	}, serverKey, serverJWK)
	if err != nil {
		return fmt.Errorf("service token: %w", err)
	}
	fmt.Println("== server ICT ==")
	serverRaw, err := exchange(client, cfg, serverKey, serverJWK, cfg.serviceClient, serviceTokens.AccessToken, cfg.serverAud, "")
	if err != nil {
		return fmt.Errorf("server ICT: %w", err)
	}
	serverHeader, serverClaims, err := printICT("server", serverRaw)
	if err != nil {
		return err
	}
	if err := verifyICT(serverRaw, jwks); err != nil {
		return fmt.Errorf("server ICT signature: %w", err)
	}

	fmt.Printf("== server ICT instance %s ==\n", cfg.altInstanceID)
	altRaw, err := exchange(client, cfg, serverKey, serverJWK, cfg.serviceClient, serviceTokens.AccessToken, cfg.serverAud, cfg.altInstanceID)
	if err != nil {
		return fmt.Errorf("alternate server ICT: %w", err)
	}
	_, altClaims, err := printICT("server-instance", altRaw)
	if err != nil {
		return err
	}
	if err := verifyICT(altRaw, jwks); err != nil {
		return fmt.Errorf("alternate server ICT signature: %w", err)
	}

	fmt.Println("== rejected server instance id ==")
	if err := expectOAuthError(client, cfg, serverKey, serverJWK, cfg.serviceClient, serviceTokens.AccessToken, cfg.serverAud, cfg.serviceClient, http.StatusBadRequest, "invalid_request"); err != nil {
		return fmt.Errorf("instance collision: %w", err)
	}
	fmt.Println("== rejected audience ==")
	if err := expectOAuthError(client, cfg, userKey, userJWK, cfg.userClient, userTokens.AccessToken, "https://evil.example", "", http.StatusForbidden, "invalid_target"); err != nil {
		return fmt.Errorf("bad audience: %w", err)
	}

	var problems []string
	check := func(ok bool, msg string) {
		if !ok {
			problems = append(problems, msg)
			fmt.Println("FAIL:", msg)
		}
	}
	checkICTCommon(check, cfg, clientHeader, clientClaims)
	check(str(clientClaims, "sub") == cfg.userSub, fmt.Sprintf("client sub = %q", str(clientClaims, "sub")))
	check(str(clientClaims, "client_id") == cfg.userClient, "client client_id")
	check(str(clientClaims, "aud") == cfg.clientAud, "client aud")
	check(hasCtx(clientClaims, cfg.ctx), "client ctx")
	check(str(clientClaims, "name") == cfg.name, fmt.Sprintf("client name = %q", str(clientClaims, "name")))
	check(str(clientClaims, "email") == cfg.email, fmt.Sprintf("client email = %q", str(clientClaims, "email")))

	checkICTCommon(check, cfg, serverHeader, serverClaims)
	check(str(serverClaims, "sub") == cfg.instanceID, fmt.Sprintf("server sub = %q", str(serverClaims, "sub")))
	check(str(serverClaims, "client_id") == cfg.serviceClient, "server client_id")
	check(str(serverClaims, "aud") == cfg.serverAud, "server aud")
	check(hasCtx(serverClaims, cfg.ctx), "server ctx")
	check(str(serverClaims, "sub") != str(serverClaims, "client_id"), "server sub must differ from service id")
	check(!has(serverClaims, "name") && !has(serverClaims, "email"), "server ICT must not contain name or email")
	check(str(serverClaims, "client_id") == str(clientClaims, "aud"), "Server-ICT.client_id == Client-ICT.aud")
	check(str(serverClaims, "aud") == str(clientClaims, "client_id"), "Server-ICT.aud == Client-ICT.client_id")
	check(str(altClaims, "sub") == cfg.altInstanceID, fmt.Sprintf("alternate sub = %q", str(altClaims, "sub")))
	check(str(altClaims, "client_id") == cfg.serviceClient, "alternate client_id")

	if len(problems) > 0 {
		return fmt.Errorf("%d claim checks failed", len(problems))
	}
	fmt.Println("PASS: client ICT, server ICT, refresh token, JWKS verification")
	return nil
}

func checkICTCommon(check func(bool, string), cfg smokeConfig, header map[string]interface{}, claims map[string]interface{}) {
	check(strings.EqualFold(str(header, "typ"), "jwt+ict"), fmt.Sprintf("typ = %q", str(header, "typ")))
	check(str(header, "alg") == cfg.alg, fmt.Sprintf("alg = %q", str(header, "alg")))
	check(str(header, "kid") == cfg.kid, fmt.Sprintf("header kid = %q", str(header, "kid")))
	check(str(claims, "iss") == cfg.issuer, fmt.Sprintf("iss = %q", str(claims, "iss")))
	check(!has(claims, "azp"), "ICT must not contain redundant azp claim")
	iat, exp := num(claims, "iat"), num(claims, "exp")
	check(iat > 0 && exp > iat, "iat/exp")
	check(str(claims, "jti") != "", "jti")
	cnf, _ := claims["cnf"].(map[string]interface{})
	jwk, _ := cnf["jwk"].(map[string]interface{})
	check(str(jwk, "kty") == "EC" && str(jwk, "crv") == "P-256" && str(jwk, "x") != "" && str(jwk, "y") != "" && str(jwk, "kid") != "", "cnf.jwk")
}

func hasCtx(claims map[string]interface{}, want string) bool {
	switch v := claims["ctx"].(type) {
	case string:
		return v == want
	case []interface{}:
		for _, item := range v {
			if s, _ := item.(string); s == want {
				return true
			}
		}
	}
	return false
}

func exchange(client *http.Client, cfg smokeConfig, key *ecdsa.PrivateKey, jwk map[string]interface{}, clientID, subject, audience, instance string) (string, error) {
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:ic_token"},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token":        {subject},
		"client_id":            {clientID},
		"audience":             {audience},
		"ctx":                  {cfg.ctx},
	}
	if instance != "" {
		form.Set("server_instance_id", instance)
	}
	tokens, err := postToken(client, cfg.exchangeURL, form, key, jwk)
	if err != nil {
		return "", err
	}
	return tokens.AccessToken, nil
}

func expectOAuthError(client *http.Client, cfg smokeConfig, key *ecdsa.PrivateKey, jwk map[string]interface{}, clientID, subject, audience, instance string, wantStatus int, wantErr string) error {
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:ic_token"},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token":        {subject},
		"client_id":            {clientID},
		"audience":             {audience},
		"ctx":                  {cfg.ctx},
	}
	if instance != "" {
		form.Set("server_instance_id", instance)
	}
	status, _, body, err := doDPoP(client, cfg.exchangeURL, form, key, jwk)
	if err != nil {
		return err
	}
	var payload struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &payload)
	if status != wantStatus || payload.Error != wantErr {
		return fmt.Errorf("status %d error %q, want %d %s, body %s", status, payload.Error, wantStatus, wantErr, snippet(body))
	}
	fmt.Printf("rejected as expected: %d %s\n", status, payload.Error)
	return nil
}

type tokenPayload struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func postToken(client *http.Client, endpoint string, form url.Values, key *ecdsa.PrivateKey, jwk map[string]interface{}) (tokenPayload, error) {
	status, _, body, err := doDPoP(client, endpoint, form, key, jwk)
	if err != nil {
		return tokenPayload{}, err
	}
	var payload tokenPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return tokenPayload{}, fmt.Errorf("status %d: %s", status, snippet(body))
	}
	if status != http.StatusOK || payload.AccessToken == "" {
		return tokenPayload{}, fmt.Errorf("status %d %s: %s", status, payload.Error, payload.ErrorDescription)
	}
	fmt.Printf("HTTP %d token_type ok, access token length %d\n", status, len(payload.AccessToken))
	return payload, nil
}

func doDPoP(client *http.Client, endpoint string, form url.Values, key *ecdsa.PrivateKey, jwk map[string]interface{}) (int, http.Header, []byte, error) {
	status, header, body, err := doOnce(client, endpoint, form, key, jwk, "")
	if err != nil {
		return 0, nil, nil, err
	}
	nonce := header.Get("DPoP-Nonce")
	if nonce != "" && status >= 400 {
		return doOnce(client, endpoint, form, key, jwk, nonce)
	}
	return status, header, body, nil
}

func doOnce(client *http.Client, endpoint string, form url.Values, key *ecdsa.PrivateKey, jwk map[string]interface{}, nonce string) (int, http.Header, []byte, error) {
	proof, err := dpopProof(key, jwk, endpoint, nonce)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), body, nil
}

func dpopProof(key *ecdsa.PrivateKey, jwk map[string]interface{}, htu, nonce string) (string, error) {
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	claims := jwt.MapClaims{"htm": "POST", "htu": htu, "iat": time.Now().Unix(), "jti": jti}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "dpop+jwt"
	token.Header["jwk"] = jwk
	return token.SignedString(key)
}

func newP256(kid string) (*ecdsa.PrivateKey, map[string]interface{}, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	jwk := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   encodeCoord(key.X, size),
		"y":   encodeCoord(key.Y, size),
		"kid": kid,
	}
	return key, jwk, nil
}

func printICT(label, raw string) (map[string]interface{}, map[string]interface{}, error) {
	header, claims, err := decodeJWT(raw)
	if err != nil {
		return nil, nil, err
	}
	fmt.Printf("--- %s ICT header ---\n%s\n", label, pretty(header))
	fmt.Printf("--- %s ICT claims ---\n%s\n", label, pretty(claims))
	return header, claims, nil
}

func verifyICT(raw string, jwks map[string]interface{}) error {
	header, _, err := decodeJWT(raw)
	if err != nil {
		return err
	}
	kid := str(header, "kid")
	keys, _ := jwks["keys"].([]interface{})
	var match map[string]interface{}
	for _, item := range keys {
		jwk, _ := item.(map[string]interface{})
		if str(jwk, "kid") == kid {
			match = jwk
			break
		}
	}
	if match == nil {
		return fmt.Errorf("JWKS has no key with kid %q", kid)
	}
	pub, err := jwkPublic(match)
	if err != nil {
		return err
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}))
	if _, err := parser.Parse(raw, func(token *jwt.Token) (interface{}, error) {
		return pub, nil
	}); err != nil {
		return err
	}
	return nil
}

func jwkPublic(jwk map[string]interface{}) (interface{}, error) {
	switch str(jwk, "kty") {
	case "EC":
		var curve elliptic.Curve
		switch str(jwk, "crv") {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", str(jwk, "crv"))
		}
		x, err := decodeB64URL(str(jwk, "x"))
		if err != nil {
			return nil, err
		}
		y, err := decodeB64URL(str(jwk, "y"))
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case "RSA":
		n, err := decodeB64URL(str(jwk, "n"))
		if err != nil {
			return nil, err
		}
		eBytes, err := decodeB64URL(str(jwk, "e"))
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 + int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: e}, nil
	default:
		return nil, fmt.Errorf("unsupported jwk kty %q", str(jwk, "kty"))
	}
}

func fetchJSON(client *http.Client, endpoint string) (map[string]interface{}, error) {
	resp, err := client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s -> %d %s", endpoint, resp.StatusCode, snippet(body))
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func waitReady(client *http.Client, endpoint string, budget time.Duration) error {
	if budget == 0 {
		return nil
	}
	deadline := time.Now().Add(budget)
	var last string
	for {
		resp, err := client.Get(endpoint)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				fmt.Printf("ready %s -> %d\n", endpoint, resp.StatusCode)
				return nil
			}
			last = resp.Status
		} else {
			last = err.Error()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for %s: %s", endpoint, last)
		}
		fmt.Printf("waiting for %s (%s)\n", endpoint, last)
		time.Sleep(3 * time.Second)
	}
}

func decodeJWT(raw string) (map[string]interface{}, map[string]interface{}, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("token does not have 3 segments")
	}
	headerBytes, err := decodeB64URL(parts[0])
	if err != nil {
		return nil, nil, err
	}
	claimBytes, err := decodeB64URL(parts[1])
	if err != nil {
		return nil, nil, err
	}
	var header, claims map[string]interface{}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return nil, nil, err
	}
	return header, claims, nil
}

func discoveryURL(tokenURL string) string {
	const suffix = "/protocol/openid-connect/token"
	if strings.HasSuffix(tokenURL, suffix) {
		return strings.TrimSuffix(tokenURL, suffix) + "/.well-known/openid-configuration"
	}
	return tokenURL
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func waitDuration() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ICT_SMOKE_WAIT_SECONDS"))
	if raw == "" {
		return 180 * time.Second
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds < 0 {
		return 180 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func encodeCoord(n *big.Int, size int) string {
	raw := n.Bytes()
	if len(raw) > size {
		raw = raw[len(raw)-size:]
	}
	if len(raw) < size {
		padded := make([]byte, size)
		copy(padded[size-len(raw):], raw)
		raw = padded
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeB64URL(value string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(value), "="))
}

func str(values map[string]interface{}, key string) string {
	if values == nil {
		return ""
	}
	text, _ := values[key].(string)
	return text
}

func has(values map[string]interface{}, key string) bool {
	_, ok := values[key]
	return ok
}

func num(values map[string]interface{}, key string) int64 {
	switch value := values[key].(type) {
	case float64:
		return int64(value)
	case int64:
		return value
	default:
		return 0
	}
}

func pretty(value interface{}) string {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(body)
}

func snippet(body []byte) string {
	text := string(body)
	if len(text) > 500 {
		return text[:500]
	}
	return text
}
