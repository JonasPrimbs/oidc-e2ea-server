/*
 * Open Identity Certification with OpenID Connect.
 *
 * Authorization Server middleware for requesting Identity Certification Tokens (ICT).
 */
package oidc2middleware

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
)

func isServiceClient(cfg *AppConfiguration, azp string) bool {
	return containsString(cfg.ServiceClients, azp)
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func resolveAudience(cfg *AppConfiguration, azp, audience, resource string, service bool) (string, *ImplResponse) {
	requested := strings.TrimSpace(audience)
	if requested == "" {
		requested = strings.TrimSpace(resource)
	}
	if len(cfg.ICTAudiences) == 0 {
		if service {
			resp := oauthError(http.StatusForbidden, "invalid_target", "service ICT exchange requires ICT_AUDIENCES")
			return "", &resp
		}
		return "", nil
	}
	allowed, ok := cfg.ICTAudiences[azp]
	if !ok {
		resp := oauthError(http.StatusForbidden, "invalid_target", fmt.Sprintf("no audience allow-list configured for authorized party %q", azp))
		return "", &resp
	}
	if requested == "" {
		if len(allowed) == 1 {
			return allowed[0], nil
		}
		resp := oauthError(http.StatusBadRequest, "invalid_request", "audience or resource is required")
		return "", &resp
	}
	if !containsString(allowed, requested) {
		resp := oauthError(http.StatusForbidden, "invalid_target", fmt.Sprintf("audience %q is not allowed for authorized party %q", requested, azp))
		return "", &resp
	}
	return requested, nil
}

func resolveServerInstanceID(cfg *AppConfiguration, serviceID, requested string) (string, *ImplResponse) {
	requested = strings.TrimSpace(requested)
	if requested == "" && cfg.ServerInstanceIDs != nil {
		requested = strings.TrimSpace(cfg.ServerInstanceIDs[serviceID])
	}
	if requested == "" {
		resp := oauthError(http.StatusBadRequest, "invalid_request", "server_instance_id is required for service ICT exchange")
		return "", &resp
	}
	if requested == serviceID {
		resp := oauthError(http.StatusBadRequest, "invalid_request", "server_instance_id must not equal the service client id")
		return "", &resp
	}
	if len(cfg.ServerInstanceAllowlist) > 0 {
		allowed, ok := cfg.ServerInstanceAllowlist[serviceID]
		if !ok || !containsString(allowed, requested) {
			resp := oauthError(http.StatusForbidden, "invalid_target", fmt.Sprintf("server_instance_id %q is not allowed for service %q", requested, serviceID))
			return "", &resp
		}
	}
	return requested, nil
}

func randomICTJTI() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func serverInstanceRequest(postForm url.Values, introspection *introspectionResponse) string {
	if postForm != nil {
		if value := strings.TrimSpace(postForm.Get("server_instance_id")); value != "" {
			return value
		}
	}
	if introspection != nil {
		if value := stringFromMap(introspection.Extra, "server_instance_id"); value != "" {
			return value
		}
	}
	return ""
}

func stringFromMap(values map[string]interface{}, key string) string {
	if values == nil {
		return ""
	}
	text, _ := values[key].(string)
	return strings.TrimSpace(text)
}

func enrichFromAccessToken(introspection *introspectionResponse, accessToken string) {
	if introspection == nil {
		return
	}
	claims := accessTokenPayload(accessToken)
	if claims == nil {
		return
	}
	if strings.TrimSpace(introspection.Azp) == "" {
		introspection.Azp = stringFromMap(claims, "azp")
	}
	if strings.TrimSpace(introspection.ClientID) == "" {
		introspection.ClientID = stringFromMap(claims, "client_id")
		if introspection.ClientID == "" {
			introspection.ClientID = introspection.Azp
		}
	}
	if strings.TrimSpace(introspection.Sub) == "" {
		introspection.Sub = stringFromMap(claims, "sub")
	}
	if introspection.Cnf.Jkt == "" {
		if cnf, ok := claims["cnf"].(map[string]interface{}); ok {
			introspection.Cnf.Jkt = stringFromMap(cnf, "jkt")
		}
	}
	if introspection.Extra == nil {
		introspection.Extra = map[string]interface{}{}
	}
	for _, key := range []string{"name", "email", "given_name", "family_name", "preferred_username", "server_instance_id"} {
		if _, exists := introspection.Extra[key]; exists {
			continue
		}
		if _, ok := claims[key]; ok {
			introspection.Extra[key] = claims[key]
		}
	}
}

func accessTokenPayload(accessToken string) map[string]interface{} {
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := decodeBase64URLField(parts[1])
	if err != nil {
		return nil
	}
	claims := map[string]interface{}{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil
	}
	return claims
}

func JWKSHandler(w http.ResponseWriter, r *http.Request) {
	cfg := Configuration
	if cfg == nil {
		writeJSON(w, http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: "configuration is not loaded",
		})
		return
	}
	document, err := jwksDocument(cfg)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, document)
}

func writeJSON(w http.ResponseWriter, code int, body interface{}) {
	_ = EncodeJSONResponse(body, &code, w)
}

func jwksDocument(cfg *AppConfiguration) (map[string]interface{}, error) {
	key, err := loadSigningKey(cfg)
	if err != nil {
		return nil, err
	}
	jwk, err := publicJWKFromSigningKey(key, cfg.KeyID, cfg.Algorithm)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"keys": []interface{}{jwk}}, nil
}

func publicJWKFromSigningKey(key interface{}, kid, alg string) (map[string]interface{}, error) {
	switch signingKey := key.(type) {
	case *ecdsa.PrivateKey:
		return ecPublicJWK(&signingKey.PublicKey, kid, alg)
	case *rsa.PrivateKey:
		return rsaPublicJWK(&signingKey.PublicKey, kid, alg), nil
	case ed25519.PrivateKey:
		pub, ok := signingKey.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("invalid ed25519 private key")
		}
		return map[string]interface{}{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
			"use": "sig",
			"alg": alg,
			"kid": kid,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported signing key type %T", key)
	}
}

func ecPublicJWK(pub *ecdsa.PublicKey, kid, alg string) (map[string]interface{}, error) {
	name, err := curveName(pub.Curve)
	if err != nil {
		return nil, err
	}
	size := (pub.Curve.Params().BitSize + 7) / 8
	return map[string]interface{}{
		"kty": "EC",
		"crv": name,
		"x":   encodeCoord(pub.X, size),
		"y":   encodeCoord(pub.Y, size),
		"kid": kid,
		"alg": alg,
		"use": "sig",
	}, nil
}

func rsaPublicJWK(pub *rsa.PublicKey, kid, alg string) map[string]interface{} {
	return map[string]interface{}{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		"kid": kid,
		"alg": alg,
		"use": "sig",
	}
}

func curveName(curve elliptic.Curve) (string, error) {
	switch curve {
	case elliptic.P256():
		return "P-256", nil
	case elliptic.P384():
		return "P-384", nil
	case elliptic.P521():
		return "P-521", nil
	default:
		return "", errors.New("unsupported elliptic curve")
	}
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
