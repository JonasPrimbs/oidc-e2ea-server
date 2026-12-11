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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testHTU      = "http://oidc2.test/ict"
	ictTypHeader = "jwt+ict"
)

func TestClientICTClaims(t *testing.T) {
	_, issuer := newTestStack(t)
	resp, dpop := exchangeICT(t, exchangeSpec{
		AZP:      "oidc2-client",
		Sub:      "user-123",
		Name:     "Test User",
		Email:    "testuser@localhost",
		Audience: "kms",
		DPoPKID:  "client-dpop-1",
	})
	claims, tok := mustICT(t, resp, issuer)
	if tok.Header["typ"] != ictTypHeader {
		t.Fatalf("typ = %v", tok.Header["typ"])
	}
	if tok.Header["kid"] != "test-kid" || tok.Header["alg"] != "ES256" {
		t.Fatalf("header = %#v", tok.Header)
	}
	if claims["iss"] != "http://localhost:8080/realms/oidc2" || claims["sub"] != "user-123" {
		t.Fatalf("iss/sub = %v %v", claims["iss"], claims["sub"])
	}
	if claims["client_id"] != "oidc2-client" || claims["aud"] != "kms" || !ctxEquals(claims["ctx"], "kms") {
		t.Fatalf("identity claims = %#v", claims)
	}
	if _, hasAZP := claims["azp"]; hasAZP {
		t.Fatalf("unexpected redundant azp claim in ICT: %#v", claims)
	}
	if claims["name"] != "Test User" || claims["email"] != "testuser@localhost" {
		t.Fatalf("user claims = %v %v", claims["name"], claims["email"])
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		t.Fatalf("client ICT missing jti claim: %#v", claims)
	}
	assertCNF(t, claims, dpop)

	defaultResp, _ := exchangeICT(t, exchangeSpec{AZP: "oidc2-client", Sub: "user-123", DPoPKID: "client-dpop-2"})
	defaultClaims, _ := mustICT(t, defaultResp, issuer)
	if defaultClaims["aud"] != "kms" || !ctxEquals(defaultClaims["ctx"], "kms") {
		t.Fatalf("defaults = aud %v ctx %v", defaultClaims["aud"], defaultClaims["ctx"])
	}
	if defaultClaims["jti"] == "" || defaultClaims["jti"] == jti {
		t.Fatalf("expected fresh unique jti on each ICT, got %v vs %v", defaultClaims["jti"], jti)
	}
}

func TestClientICTFullJWKBinding(t *testing.T) {
	_, issuer := newTestStack(t)
	// Without kid in DPoP jwk header, cnf.jwk.kid falls back to the RFC 7638 thumbprint.
	resp, dpop := exchangeICT(t, exchangeSpec{
		AZP: "oidc2-client", Sub: "user-123", Audience: "kms",
	})
	claims, _ := mustICT(t, resp, issuer)
	assertCNF(t, claims, dpop)

	// Private key fields / extra fields in DPoP header must never leak into cnf.jwk.
	sanitized, err := sanitizePublicJWK(map[string]interface{}{
		"kty":   "EC",
		"crv":   "P-256",
		"x":     dpop["x"],
		"y":     dpop["y"],
		"d":     "SECRET-PRIVATE-SCALAR",
		"extra": "evil",
	}, "fallback-kid")
	if err != nil {
		t.Fatal(err)
	}
	if _, hasD := sanitized["d"]; hasD {
		t.Fatalf("private key field d leaked into sanitized cnf.jwk: %#v", sanitized)
	}
	if _, hasExtra := sanitized["extra"]; hasExtra {
		t.Fatalf("unexpected extra field leaked into sanitized cnf.jwk: %#v", sanitized)
	}
	if sanitized["kid"] != "fallback-kid" {
		t.Fatalf("kid = %v, want fallback-kid", sanitized["kid"])
	}
}

func TestClientICTUserClaimsOptional(t *testing.T) {
	_, issuer := newTestStack(t)
	resp, _ := exchangeICT(t, exchangeSpec{AZP: "oidc2-client", Sub: "user-123", Audience: "kms"})
	claims, _ := mustICT(t, resp, issuer)
	if _, ok := claims["name"]; ok {
		t.Fatalf("name = %v", claims["name"])
	}
	if _, ok := claims["email"]; ok {
		t.Fatalf("email = %v", claims["email"])
	}
}

func TestClientICTClaimsFromAccessTokenJWT(t *testing.T) {
	_, issuer := newTestStack(t)
	resp, _ := exchangeICT(t, exchangeSpec{
		AZP:             "oidc2-client",
		Sub:             "user-from-jwt",
		Name:            "JWT Name",
		Email:           "jwt@localhost",
		Audience:        "kms",
		ClaimsOnlyInJWT: true,
	})
	claims, _ := mustICT(t, resp, issuer)
	if claims["sub"] != "user-from-jwt" || claims["client_id"] != "oidc2-client" || claims["name"] != "JWT Name" || claims["email"] != "jwt@localhost" {
		t.Fatalf("claims = %#v", claims)
	}
}

func TestClientICTResourceAudience(t *testing.T) {
	_, issuer := newTestStack(t)
	resp, _ := exchangeICT(t, exchangeSpec{AZP: "oidc2-client", Sub: "user-123", Resource: "kms"})
	claims, _ := mustICT(t, resp, issuer)
	if claims["aud"] != "kms" {
		t.Fatalf("aud = %v", claims["aud"])
	}
}

func TestServerICTClaims(t *testing.T) {
	_, issuer := newTestStack(t)
	resp, dpop := exchangeICT(t, exchangeSpec{
		AZP:        "kms",
		Sub:        "service-account-uuid",
		Name:       "Should Not Appear",
		Email:      "svc@localhost",
		Audience:   "oidc2-client",
		Ctx:        "kms",
		DPoPKID:    "server-dpop-1",
		InstanceID: "",
	})
	claims, tok := mustICT(t, resp, issuer)
	if tok.Header["typ"] != ictTypHeader {
		t.Fatalf("typ = %v", tok.Header["typ"])
	}
	if claims["sub"] != "kms-rs-01" || claims["client_id"] != "kms" || claims["aud"] != "oidc2-client" || !ctxEquals(claims["ctx"], "kms") {
		t.Fatalf("claims = %#v", claims)
	}
	if claims["sub"] == claims["client_id"] {
		t.Fatal("server instance id collided with the service id")
	}
	if _, ok := claims["name"]; ok {
		t.Fatalf("server ICT included name %v", claims["name"])
	}
	if _, ok := claims["email"]; ok {
		t.Fatalf("server ICT included email %v", claims["email"])
	}
	if jti, _ := claims["jti"].(string); jti == "" {
		t.Fatalf("server ICT missing jti claim: %#v", claims)
	}
	assertCNF(t, claims, dpop)

	override, _ := exchangeICT(t, exchangeSpec{
		AZP: "kms", Sub: "service-account-uuid", Audience: "oidc2-client", InstanceID: "server-instance-1",
	})
	overrideClaims, _ := mustICT(t, override, issuer)
	if overrideClaims["sub"] != "server-instance-1" || overrideClaims["client_id"] != "kms" {
		t.Fatalf("override = %#v", overrideClaims)
	}
}

func TestRejectAudienceInstanceAndClientMismatch(t *testing.T) {
	cases := []struct {
		name string
		spec exchangeSpec
		code int
		err  string
	}{
		{name: "audience", spec: exchangeSpec{AZP: "oidc2-client", Sub: "user-123", Audience: "https://evil.example"}, code: http.StatusForbidden, err: "invalid_target"},
		{name: "client", spec: exchangeSpec{AZP: "oidc2-client", FormClientID: "other-app", Sub: "user-123", Audience: "kms"}, code: http.StatusBadRequest, err: "invalid_request"},
		{name: "instance-collision", spec: exchangeSpec{AZP: "kms", Sub: "svc", Audience: "oidc2-client", InstanceID: "kms"}, code: http.StatusBadRequest, err: "invalid_request"},
		{name: "instance-denied", spec: exchangeSpec{AZP: "kms", Sub: "svc", Audience: "oidc2-client", InstanceID: "other-instance"}, code: http.StatusForbidden, err: "invalid_target"},
		{name: "ctx-denied", spec: exchangeSpec{AZP: "oidc2-client", Sub: "user-123", Audience: "kms", Ctx: "evil-ctx"}, code: http.StatusForbidden, err: "invalid_target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newTestStack(t)
			resp, _ := exchangeICT(t, tc.spec)
			mustError(t, resp, tc.code, tc.err)
		})
	}
}

func TestLegacyMultiCtxWithoutAudienceConfig(t *testing.T) {
	cfg, issuer := newTestStack(t)
	cfg.ICTAudiences = nil
	cfg.ServiceClients = nil
	cfg.AthCtx = map[string][]string{"oidc2-client": {"koala-keys", "koala-signalling"}}

	resp, dpop := exchangeICT(t, exchangeSpec{AZP: "oidc2-client", Sub: "user-123", Username: "alice", Name: "Alice", EmptyFormClient: true})
	claims, tok := mustICT(t, resp, issuer)
	if tok.Header["typ"] != ictTypHeader {
		t.Fatalf("typ = %v", tok.Header["typ"])
	}
	if _, ok := claims["aud"]; ok {
		t.Fatalf("legacy ICT has aud %v", claims["aud"])
	}
	ctx, ok := claims["ctx"].([]interface{})
	if !ok || len(ctx) != 2 || ctx[0] != "koala-keys" || ctx[1] != "koala-signalling" {
		t.Fatalf("ctx = %#v", claims["ctx"])
	}
	if claims["preferred_username"] != "alice" || claims["name"] != "Alice" || claims["client_id"] != "oidc2-client" {
		t.Fatalf("legacy claims = %#v", claims)
	}
	assertCNF(t, claims, dpop)
}

func TestJWKSHandlerVerifiesICT(t *testing.T) {
	newTestStack(t)
	resp, _ := exchangeICT(t, exchangeSpec{AZP: "oidc2-client", Sub: "user-123", Audience: "kms", DPoPKID: "client-dpop-1"})
	if resp.Code != http.StatusOK {
		t.Fatalf("status %d %#v", resp.Code, resp.Body)
	}
	raw := resp.Body.(TokenRequest200Response).AccessToken

	router := NewRouter(NewDefaultAPIController(NewDefaultAPIService()))
	for _, path := range []string{"/jwks", "/.well-known/jwks.json"} {
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status %d body %s", path, rr.Code, rr.Body.String())
		}
		var doc struct {
			Keys []map[string]interface{} `json:"keys"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Keys) != 1 || doc.Keys[0]["kid"] != "test-kid" || doc.Keys[0]["alg"] != "ES256" {
			t.Fatalf("jwks = %#v", doc.Keys)
		}
		pub, err := publicKeyFromJWK(doc.Keys[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jwt.Parse(raw, func(token *jwt.Token) (interface{}, error) {
			if token.Header["typ"] != ictTypHeader {
				t.Fatalf("typ = %v", token.Header["typ"])
			}
			return pub, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseICTConfig(t *testing.T) {
	list, err := parseStringList(`["kms"," oidc2-client "]`)
	if err != nil || len(list) != 2 || list[0] != "kms" || list[1] != "oidc2-client" {
		t.Fatalf("list = %#v err = %v", list, err)
	}
	if _, err := parseStringList(`{"kms":true}`); err == nil {
		t.Fatal("expected invalid SERVICE_CLIENTS")
	}
	ids, err := parseStringMap(`{"kms":"kms-rs-01"}`, "SERVER_INSTANCE_IDS")
	if err != nil || ids["kms"] != "kms-rs-01" {
		t.Fatalf("ids = %#v err = %v", ids, err)
	}
}

func TestSecurityHardeningJWKAndAllowlistAndClaimFiltering(t *testing.T) {
	// Malformed JWK must return errors instead of panicking on unchecked type assertions.
	for _, bad := range []map[string]interface{}{
		{"kty": "EC", "crv": "P-256", "x": 123, "y": "abc"},
		{"kty": "EC", "crv": "P-256", "x": "", "y": ""},
		{"kty": "RSA", "n": 42, "e": "AQAB"},
		{"kty": "OKP", "crv": "Ed25519", "x": "AQID"},
	} {
		if _, err := publicKeyFromJWK(bad); err == nil {
			t.Fatalf("expected publicKeyFromJWK error for %#v", bad)
		}
		if _, err := canonicalJWK(bad); err == nil && bad["kty"] != "OKP" {
			t.Fatalf("expected canonicalJWK error for %#v", bad)
		}
	}

	// ServerInstanceAllowlist must fail closed when configured with an empty list or missing service key.
	cfgEmpty := &AppConfiguration{
		ServerInstanceAllowlist: map[string][]string{"kms": {}},
	}
	if _, errResp := resolveServerInstanceID(cfgEmpty, "kms", "kms-rs-01"); errResp == nil || errResp.Code != http.StatusForbidden {
		t.Fatalf("empty allowlist should fail closed with 403, got %#v", errResp)
	}
	cfgOther := &AppConfiguration{
		ServerInstanceAllowlist: map[string][]string{"other-svc": {"node-1"}},
	}
	if _, errResp := resolveServerInstanceID(cfgOther, "kms", "kms-rs-01"); errResp == nil || errResp.Code != http.StatusForbidden {
		t.Fatalf("unconfigured service in non-empty allowlist should fail closed with 403, got %#v", errResp)
	}

	// userInfoFromIntrospection must not leak raw internal Keycloak token metadata.
	intro := &introspectionResponse{
		Sub:      "user-1",
		Username: "alice",
		Extra: map[string]interface{}{
			"name":               "Alice",
			"email":              "alice@example.com",
			"typ":                "Bearer",
			"jti":                "at-jti-leak",
			"realm_access":       map[string]interface{}{"roles": []string{"admin"}},
			"allowed-origins":    []string{"*"},
			"server_instance_id": "forged-node",
		},
	}
	ui := userInfoFromIntrospection(intro)
	if ui["name"] != "Alice" || ui["email"] != "alice@example.com" || ui["preferred_username"] != "alice" {
		t.Fatalf("missing expected identity claims: %#v", ui)
	}
	for _, forbidden := range []string{"typ", "jti", "realm_access", "allowed-origins", "server_instance_id"} {
		if _, exists := ui[forbidden]; exists {
			t.Fatalf("unexpected internal claim %q leaked into userInfo: %#v", forbidden, ui)
		}
	}
}

func TestDevSigningKeyParses(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "keycloak", "dev-keys", "ict_es256.pem")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Skip("local dev signing key keycloak/dev-keys/ict_es256.pem not generated")
	}
	key, err := loadSigningKey(&AppConfiguration{KeyFile: path, Algorithm: "ES256"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("key type %T", key)
	}
}

type exchangeSpec struct {
	AZP             string
	FormClientID    string
	EmptyFormClient bool
	Sub             string
	Username        string
	Name            string
	Email           string
	Audience        string
	Resource        string
	Ctx             string
	InstanceID      string
	DPoPKID         string
	ClaimsOnlyInJWT bool
}

func newTestStack(t *testing.T) (*AppConfiguration, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ict.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &AppConfiguration{
		KeyFile:     path,
		KeyID:       "test-kid",
		Issuer:      "http://localhost:8080/realms/oidc2",
		Algorithm:   "ES256",
		TokenPeriod: 300,
		AthCtx: map[string][]string{
			"oidc2-client": {"kms"},
			"kms":          {"kms"},
		},
		ServiceClients: []string{"kms"},
		ICTAudiences: map[string][]string{
			"oidc2-client": {"kms"},
			"kms":          {"oidc2-client"},
		},
		ServerInstanceIDs:       map[string]string{"kms": "kms-rs-01"},
		ServerInstanceAllowlist: map[string][]string{"kms": {"kms-rs-01", "server-instance-1"}},
	}
	prev := Configuration
	Configuration = cfg
	t.Cleanup(func() { Configuration = prev })
	return cfg, key
}

func exchangeICT(t *testing.T, spec exchangeSpec) (ImplResponse, map[string]interface{}) {
	t.Helper()
	if Configuration == nil {
		t.Fatal("newTestStack was not called")
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpop := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   encodeCoord(dpopKey.X, 32),
		"y":   encodeCoord(dpopKey.Y, 32),
	}
	if spec.DPoPKID != "" {
		dpop["kid"] = spec.DPoPKID
	}
	jkt, err := jwkThumbprint(dpop)
	if err != nil {
		t.Fatal(err)
	}
	intro := map[string]interface{}{
		"active":     true,
		"scope":      "openid profile email",
		"client_id":  spec.AZP,
		"azp":        spec.AZP,
		"sub":        spec.Sub,
		"username":   spec.Username,
		"token_type": "DPoP",
		"cnf":        map[string]interface{}{"jkt": jkt},
	}
	if spec.Name != "" {
		intro["name"] = spec.Name
	}
	if spec.Email != "" {
		intro["email"] = spec.Email
	}
	subjectToken := "opaque-subject-token"
	if spec.ClaimsOnlyInJWT {
		intro = map[string]interface{}{"active": true, "scope": "openid"}
		payload := map[string]interface{}{
			"azp": spec.AZP,
			"sub": spec.Sub,
			"cnf": map[string]interface{}{"jkt": jkt},
		}
		if spec.Name != "" {
			payload["name"] = spec.Name
		}
		if spec.Email != "" {
			payload["email"] = spec.Email
		}
		subjectToken = unsignedJWT(payload)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(intro)
	}))
	t.Cleanup(srv.Close)
	Configuration.IntrospectionEndpoint = srv.URL

	jtiBuf := make([]byte, 16)
	if _, err := rand.Read(jtiBuf); err != nil {
		t.Fatal(err)
	}
	jti := base64.RawURLEncoding.EncodeToString(jtiBuf)
	proof := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"htm": "POST",
		"htu": testHTU,
		"iat": time.Now().Unix(),
		"jti": jti,
	})
	proof.Header["typ"] = "dpop+jwt"
	proof.Header["jwk"] = dpop
	signed, err := proof.SignedString(dpopKey)
	if err != nil {
		t.Fatal(err)
	}
	formClient := spec.AZP
	if spec.EmptyFormClient {
		formClient = ""
	} else if spec.FormClientID != "" {
		formClient = spec.FormClientID
	}
	form := url.Values{}
	if spec.Ctx != "" {
		form.Set("ctx", spec.Ctx)
	}
	if spec.InstanceID != "" {
		form.Set("server_instance_id", spec.InstanceID)
	}
	resp, err := NewDefaultAPIService().TokenRequest(
		context.Background(),
		form,
		"urn:ietf:params:oauth:grant-type:token-exchange",
		formClient,
		"", "", "", "",
		"",
		spec.Resource,
		spec.Audience,
		subjectToken,
		"urn:ietf:params:oauth:token-type:access_token",
		"urn:ietf:params:oauth:token-type:ic_token",
		"", "",
		signed,
		"",
		testHTU,
	)
	if err != nil {
		t.Fatal(err)
	}
	return resp, dpop
}

func mustICT(t *testing.T, resp ImplResponse, issuer *ecdsa.PrivateKey) (jwt.MapClaims, *jwt.Token) {
	t.Helper()
	if resp.Code != http.StatusOK {
		t.Fatalf("status %d body %#v", resp.Code, resp.Body)
	}
	body, ok := resp.Body.(TokenRequest200Response)
	if !ok {
		t.Fatalf("body type %T", resp.Body)
	}
	tok, err := jwt.Parse(body.AccessToken, func(token *jwt.Token) (interface{}, error) {
		if token.Header["alg"] != "ES256" {
			t.Fatalf("alg = %v", token.Header["alg"])
		}
		return &issuer.PublicKey, nil
	})
	if err != nil || !tok.Valid {
		t.Fatalf("parse ICT: %v", err)
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatalf("claims type %T", tok.Claims)
	}
	return claims, tok
}

func mustError(t *testing.T, resp ImplResponse, code int, errCode string) {
	t.Helper()
	if resp.Code != code {
		t.Fatalf("status %d body %#v, want %d", resp.Code, resp.Body, code)
	}
	body, ok := resp.Body.(TokenResponseError)
	if !ok {
		t.Fatalf("body type %T", resp.Body)
	}
	if body.Error != errCode {
		t.Fatalf("error %q (%s), want %q", body.Error, body.ErrorDescription, errCode)
	}
}

func ctxEquals(raw interface{}, want string) bool {
	items, ok := raw.([]interface{})
	return ok && len(items) == 1 && items[0] == want
}

func assertCNF(t *testing.T, claims jwt.MapClaims, dpop map[string]interface{}) {
	t.Helper()
	cnf, ok := claims["cnf"].(map[string]interface{})
	if !ok {
		t.Fatalf("cnf = %#v", claims["cnf"])
	}
	if _, hasJKT := cnf["jkt"]; hasJKT {
		t.Fatalf("unexpected redundant cnf.jkt alongside cnf.jwk in ICT: %#v", cnf)
	}
	jwk, ok := cnf["jwk"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing cnf.jwk in ICT: %#v", cnf)
	}
	if jwk["kty"] != dpop["kty"] || jwk["crv"] != dpop["crv"] || jwk["x"] != dpop["x"] || jwk["y"] != dpop["y"] {
		t.Fatalf("cnf.jwk = %#v does not match dpop key %#v", jwk, dpop)
	}
	thumb, err := jwkThumbprint(dpop)
	if err != nil {
		t.Fatal(err)
	}
	gotThumb, err := jwkThumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	if gotThumb != thumb {
		t.Fatalf("cnf.jwk thumbprint = %s, want %s", gotThumb, thumb)
	}
	wantKID, _ := dpop["kid"].(string)
	if wantKID == "" {
		wantKID = thumb
	}
	if jwk["kid"] != wantKID {
		t.Fatalf("cnf.jwk.kid = %v, want %s", jwk["kid"], wantKID)
	}
}

func unsignedJWT(payload map[string]interface{}) string {
	body, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(body) + ".x"
}
