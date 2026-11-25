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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// upstreamHTTPClient bounds outbound Keycloak requests so hung upstreams do not leak goroutines.
var upstreamHTTPClient = &http.Client{Timeout: 15 * time.Second}

// DefaultAPIService is a service that implements the logic for the DefaultAPIServicer
// This service should implement the business logic for every endpoint for the DefaultAPI API.
// Include any external packages or services that will be required by this service.
type DefaultAPIService struct {
}

// NewDefaultAPIService creates a default api service
func NewDefaultAPIService() *DefaultAPIService {
	return &DefaultAPIService{}
}

// TokenRequest - Request a token.
func (s *DefaultAPIService) TokenRequest(ctx context.Context, postForm url.Values, grantType string, clientId string, code string, redirectUri string, clientSecret string, refreshToken string, scope string, resource string, audience string, subjectToken string, subjectTokenType string, requestedTokenType string, actorToken string, actorTokenType string, dpop string, authorizationHeader string, requestURL string) (ImplResponse, error) {
	cfg := Configuration

	if !isICTRequest(grantType, requestedTokenType) {
		log.Printf("Received non-ICT token request with grant_type=%q requested_token_type=%q, forwarding to token endpoint", grantType, requestedTokenType)
		return forwardTokenRequest(ctx, cfg, postForm, dpop, authorizationHeader)
	}

	if subjectToken == "" {
		return oauthError(http.StatusBadRequest, "invalid_request", "subject_token is required for ICT requests"), nil
	}
	if subjectTokenType != "" && subjectTokenType != "urn:ietf:params:oauth:token-type:access_token" {
		return oauthError(http.StatusBadRequest, "invalid_request", "subject_token_type must identify an access token"), nil
	}

	introspection, errResp := introspectToken(ctx, cfg, subjectToken)
	if errResp != nil {
		return *errResp, nil
	}
	if !introspection.Active {
		return oauthError(http.StatusBadRequest, "invalid_grant", "subject_token is inactive"), nil
	}
	if scope != "" && !hasRequiredScopes(introspection.Scope, scope) {
		return oauthError(http.StatusForbidden, "insufficient_scope", "subject_token does not contain the required scope"), nil
	}

	subjectJkt := resolveSubjectTokenJkt(introspection, subjectToken)
	if subjectJkt == "" {
		return oauthError(
			http.StatusBadRequest,
			"invalid_token",
			"subject_token must be a DPoP-bound access token (cnf.jkt required for ICT exchange)",
		), nil
	}
	if strings.TrimSpace(dpop) == "" {
		return oauthError(
			http.StatusBadRequest,
			"invalid_dpop_proof",
			"DPoP proof header is required for ICT token exchange",
		), nil
	}
	_, confirmedJWK, err := validateDPoPProof(dpop, subjectJkt, requestURL)
	if err != nil {
		return oauthError(http.StatusBadRequest, "invalid_dpop_proof", err.Error()), nil
	}
	introspection.Cnf.Jkt = subjectJkt
	enrichFromAccessToken(introspection, subjectToken)

	azp := introspection.authorizedParty()
	if azp == "" {
		return oauthError(http.StatusBadRequest, "invalid_token", "subject_token is missing authorized party (azp/client_id)"), nil
	}
	requestedCtx := ""
	if postForm != nil {
		requestedCtx = strings.TrimSpace(postForm.Get("ctx"))
	}
	ctxClaims, errResp := resolveCtxClaims(cfg, introspection, requestedCtx)
	if errResp != nil {
		return *errResp, nil
	}

	if formClient := strings.TrimSpace(clientId); formClient != "" && formClient != azp {
		return oauthError(http.StatusBadRequest, "invalid_request", "client_id does not match the subject token authorized party"), nil
	}
	if strings.TrimSpace(audience) != "" && strings.TrimSpace(resource) != "" && strings.TrimSpace(audience) != strings.TrimSpace(resource) {
		return oauthError(http.StatusBadRequest, "invalid_request", "audience and resource must match when both are set"), nil
	}
	service := isServiceClient(cfg, azp)
	aud, errResp := resolveAudience(cfg, azp, audience, resource, service)
	if errResp != nil {
		return *errResp, nil
	}
	var userInfo map[string]interface{}
	if service {
		introspection.Sub, errResp = resolveServerInstanceID(cfg, azp, serverInstanceRequest(postForm, introspection))
		if errResp != nil {
			return *errResp, nil
		}
	} else {
		if strings.TrimSpace(introspection.Sub) == "" {
			return oauthError(http.StatusBadRequest, "invalid_token", "subject_token is missing sub"), nil
		}
		userInfo = userInfoFromIntrospection(introspection)
	}

	issuedAt := time.Now().UTC()
	expiresAt := issuedAt.Add(time.Duration(cfg.TokenPeriod) * time.Second)
	ict, err := issueICT(cfg, azp, aud, introspection, confirmedJWK, userInfo, ctxClaims, issuedAt, expiresAt)
	if err != nil {
		return Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		}), nil
	}

	respScope := strings.TrimSpace(introspection.Scope)
	if scope != "" {
		respScope = scope
	}

	return Response(http.StatusOK, TokenRequest200Response{
		AccessToken:        ict,
		TokenType:          "DPoP",
		ExpiresIn:          int64(cfg.TokenPeriod),
		Scope:              respScope,
		DpopJkt:            introspection.Cnf.Jkt,
		IssuedTokenType:    "urn:ietf:params:oauth:token-type:ic_token",
		RequestedTokenType: "urn:ietf:params:oauth:token-type:ic_token",
		ClientId:           azp,
	}), nil
}

// TokenRequestPreflight - CORS preflight request
func (s *DefaultAPIService) TokenRequestPreflight(ctx context.Context) (ImplResponse, error) {
	// TODO - update TokenRequestPreflight with the required logic for this service method.
	// Add api_default_service.go to the .openapi-generator-ignore to avoid overwriting this service implementation when updating open api generation.

	// TODO: Uncomment the next line to return response Response(204, {}) or use other options such as http.Ok ...
	// return Response(204, nil),nil

	return Response(http.StatusNotImplemented, nil), errors.New("TokenRequestPreflight method not implemented")
}

type introspectionResponse struct {
	Active    bool                   `json:"active"`
	Scope     string                 `json:"scope"`
	ClientID  string                 `json:"client_id"`
	Azp       string                 `json:"azp"`
	Username  string                 `json:"username"`
	TokenType string                 `json:"token_type"`
	Sub       string                 `json:"sub"`
	Aud       any                    `json:"aud"`
	Iss       string                 `json:"iss"`
	Exp       int64                  `json:"exp"`
	Iat       int64                  `json:"iat"`
	Nbf       int64                  `json:"nbf"`
	Cnf       introspectionCNF       `json:"cnf"`
	Extra     map[string]interface{} `json:"-"`
}

type introspectionCNF struct {
	Jkt string `json:"jkt"`
}

func (r *introspectionResponse) UnmarshalJSON(data []byte) error {
	type alias introspectionResponse
	aux := alias{}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	extra := map[string]interface{}{}
	if err := json.Unmarshal(data, &extra); err != nil {
		return err
	}
	delete(extra, "active")
	delete(extra, "scope")
	delete(extra, "client_id")
	delete(extra, "azp")
	delete(extra, "username")
	delete(extra, "token_type")
	delete(extra, "sub")
	delete(extra, "aud")
	delete(extra, "iss")
	delete(extra, "exp")
	delete(extra, "iat")
	delete(extra, "nbf")
	delete(extra, "cnf")
	*r = introspectionResponse(aux)
	r.Extra = extra
	return nil
}

func (r introspectionResponse) IsDPoPToken() bool {
	return strings.EqualFold(r.TokenType, "DPoP") || r.Cnf.Jkt != ""
}

// Returns the confirmation thumbprint for subjectToken
func resolveSubjectTokenJkt(introspection *introspectionResponse, subjectToken string) string {
	if introspection.Cnf.Jkt != "" {
		return introspection.Cnf.Jkt
	}
	return jktFromAccessTokenJWT(subjectToken)
}

func jktFromAccessTokenJWT(accessToken string) string {
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := decodeBase64URLField(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	cnf, ok := claims["cnf"].(map[string]interface{})
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return strings.TrimSpace(jkt)
}

func jktLogPrefix(jkt string) string {
	if len(jkt) <= 8 {
		return jkt
	}
	return jkt[:8]
}

type dpopProofClaims struct {
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	JTI string `json:"jti"`
	jwt.RegisteredClaims
}

func isICTRequest(grantType, requestedTokenType string) bool {
	return grantType == "urn:ietf:params:oauth:grant-type:token-exchange" && requestedTokenType == "urn:ietf:params:oauth:token-type:ic_token"
}

func forwardTokenRequest(ctx context.Context, cfg *AppConfiguration, form url.Values, dpopProof string, authorizationHeader string) (ImplResponse, error) {
	if form == nil {
		form = url.Values{}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		}), nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Forward the DPoP proof as an HTTP header so Keycloak can
	// bind the issued access token to the client's public key when DPoP is used
	if dpopProof != "" {
		req.Header.Set("DPoP", dpopProof)
	}
	if authorizationHeader != "" {
		req.Header.Set("Authorization", authorizationHeader)
	}

	return doJSONRequest(req)
}

func introspectToken(ctx context.Context, cfg *AppConfiguration, token string) (*introspectionResponse, *ImplResponse) {
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "access_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.IntrospectionEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return nil, &resp
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if credentials := os.Getenv("INTROSPECTION_CREDENTIALS"); credentials != "" {
		req.Header.Set("Authorization", credentials)
	}

	httpResp, err := upstreamHTTPClient.Do(req)
	if err != nil {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return nil, &resp
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode == http.StatusUnauthorized {
		resp := oauthError(http.StatusUnauthorized, "invalid_client", "introspection request was rejected")
		return nil, &resp
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: fmt.Sprintf("introspection endpoint returned status %d", httpResp.StatusCode),
		})
		return nil, &resp
	}

	var introspection introspectionResponse
	if err := json.NewDecoder(httpResp.Body).Decode(&introspection); err != nil {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return nil, &resp
	}

	return &introspection, nil
}

func hasRequiredScopes(granted, requested string) bool {
	grantedSet := map[string]struct{}{}
	for _, part := range strings.Fields(granted) {
		grantedSet[part] = struct{}{}
	}
	for _, part := range strings.Fields(requested) {
		if _, ok := grantedSet[part]; !ok {
			return false
		}
	}
	return true
}

// dpopProofMaxAge is the maximum acceptable age of a DPoP proof
var dpopProofMaxAge = getDPoPProofMaxAge()

func getDPoPProofMaxAge() time.Duration {
	const defaultMaxAge = 5 * time.Minute

	raw := strings.TrimSpace(os.Getenv("DPOP_MAX_AGE"))
	if raw == "" {
		return defaultMaxAge
	}

	if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}

	return defaultMaxAge
}

// jtiEntry holds the expiry time for a DPoP proof jti stored in the replay cache
type jtiEntry struct {
	expiresAt time.Time
}

// dpopJTICache stores recently seen DPoP proof JTIs to prevent replay attacks
var dpopJTICache sync.Map

func init() {
	// GC to maintain clear cache
	go func() {
		for range time.Tick(time.Minute) {
			now := time.Now()
			dpopJTICache.Range(func(k, v interface{}) bool {
				if e, ok := v.(jtiEntry); ok && now.After(e.expiresAt) {
					dpopJTICache.Delete(k)
				}
				return true
			})
		}
	}()
}

func validateDPoPProof(raw string, expectedJKT string, expectedHTU string) (*dpopProofClaims, map[string]interface{}, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"}),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(10*time.Second),
	)

	var confirmedJWK map[string]interface{}
	claims := &dpopProofClaims{}
	token, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (interface{}, error) {
		// The typ JOSE header MUST be "dpop+jwt"
		typHeader, _ := token.Header["typ"].(string)
		if !strings.EqualFold(typHeader, "dpop+jwt") {
			return nil, fmt.Errorf("dpop proof typ must be dpop+jwt, got %q", typHeader)
		}
		jwkHeader, ok := token.Header["jwk"]
		if !ok {
			return nil, errors.New("missing jwk header")
		}
		jwk, ok := jwkHeader.(map[string]interface{})
		if !ok {
			return nil, errors.New("invalid jwk header")
		}
		pub, err := publicKeyFromJWK(jwk)
		if err != nil {
			return nil, err
		}
		thumbprint, err := jwkThumbprint(jwk)
		if err != nil {
			return nil, err
		}
		if expectedJKT != "" && thumbprint != expectedJKT {
			return nil, errors.New("dpop proof does not match subject token binding")
		}
		sanitized, err := sanitizePublicJWK(jwk, thumbprint)
		if err != nil {
			return nil, err
		}
		confirmedJWK = sanitized
		return pub, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if !token.Valid || confirmedJWK == nil {
		return nil, nil, errors.New("invalid dpop proof")
	}
	if !strings.EqualFold(claims.HTM, http.MethodPost) {
		return nil, nil, errors.New("invalid htm claim in dpop proof")
	}
	// htu MUST match the target URI of the HTTP request
	if expectedHTU != "" {
		if !strings.EqualFold(
			strings.TrimRight(claims.HTU, "/"),
			strings.TrimRight(expectedHTU, "/"),
		) {
			return nil, nil, fmt.Errorf("invalid htu claim: got %q, expected %q", claims.HTU, expectedHTU)
		}
	}
	if claims.JTI == "" {
		return nil, nil, errors.New("missing jti claim in dpop proof")
	}
	if claims.IssuedAt == nil || time.Since(claims.IssuedAt.Time) > dpopProofMaxAge {
		return nil, nil, errors.New("dpop proof is stale")
	}
	// Reject replayed DPoP proofs by checking the jti uniqueness
	expiresAt := claims.IssuedAt.Time.Add(dpopProofMaxAge)
	if _, alreadySeen := dpopJTICache.LoadOrStore(claims.JTI, jtiEntry{expiresAt: expiresAt}); alreadySeen {
		return nil, nil, errors.New("dpop proof jti has already been used (replay attack)")
	}
	return claims, confirmedJWK, nil
}

// Maps introspection fields into ICT claim inputs
func (r *introspectionResponse) authorizedParty() string {
	if strings.TrimSpace(r.Azp) != "" {
		return strings.TrimSpace(r.Azp)
	}
	return strings.TrimSpace(r.ClientID)
}

func resolveCtxClaims(cfg *AppConfiguration, introspection *introspectionResponse, requestedCtx string) ([]string, *ImplResponse) {
	if len(cfg.AthCtx) == 0 {
		return nil, nil
	}
	azp := introspection.authorizedParty()
	if azp == "" {
		resp := oauthError(http.StatusBadRequest, "invalid_token", "subject_token is missing authorized party (azp)")
		return nil, &resp
	}
	ctxClaims, ok := cfg.AthCtx[azp]
	if !ok {
		resp := oauthError(http.StatusForbidden, "invalid_client", fmt.Sprintf("no ctx mapping configured for authorized party %q", azp))
		return nil, &resp
	}
	requestedCtx = strings.TrimSpace(requestedCtx)
	if requestedCtx == "" {
		return ctxClaims, nil
	}
	parts := strings.FieldsFunc(requestedCtx, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})
	narrowed := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		if !containsString(ctxClaims, part) {
			resp := oauthError(http.StatusForbidden, "invalid_target", fmt.Sprintf("ctx %q is not allowed for authorized party %q", part, azp))
			return nil, &resp
		}
		if _, dup := seen[part]; !dup {
			seen[part] = struct{}{}
			narrowed = append(narrowed, part)
		}
	}
	return narrowed, nil
}

// allowedUserIdentityClaims restricts the optional user claims copied into Client ICTs
// so internal Keycloak access-token metadata (typ, realm_access, sid, jti, etc.) is never leaked.
var allowedUserIdentityClaims = map[string]struct{}{
	"name":               {},
	"email":              {},
	"email_verified":     {},
	"given_name":         {},
	"family_name":        {},
	"preferred_username": {},
	"picture":            {},
	"locale":             {},
}

func userInfoFromIntrospection(introspection *introspectionResponse) map[string]interface{} {
	userInfo := map[string]interface{}{}
	if introspection.Sub != "" {
		userInfo["sub"] = introspection.Sub
	}
	if introspection.Username != "" {
		userInfo["preferred_username"] = introspection.Username
	}
	for key, value := range introspection.Extra {
		if _, allowed := allowedUserIdentityClaims[key]; allowed {
			userInfo[key] = value
		}
	}
	return userInfo
}

func fetchUserInfo(ctx context.Context, cfg *AppConfiguration, subjectToken string) (map[string]interface{}, *ImplResponse) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.UserInfoEndpoint, nil)
	if err != nil {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return nil, &resp
	}
	req.Header.Set("Authorization", "Bearer "+subjectToken)

	httpResp, err := upstreamHTTPClient.Do(req)
	if err != nil {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return nil, &resp
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode == http.StatusUnauthorized {
		resp := oauthError(http.StatusUnauthorized, "invalid_token", "userinfo request was rejected")
		return nil, &resp
	}
	if httpResp.StatusCode == http.StatusForbidden {
		resp := oauthError(http.StatusForbidden, "insufficient_scope", "userinfo request is not permitted for the subject token")
		return nil, &resp
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: fmt.Sprintf("userinfo endpoint returned status %d", httpResp.StatusCode),
		})
		return nil, &resp
	}

	payload := map[string]interface{}{}
	if err := json.NewDecoder(httpResp.Body).Decode(&payload); err != nil {
		resp := Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		})
		return nil, &resp
	}
	return payload, nil
}

func issueICT(cfg *AppConfiguration, clientID string, aud string, introspection *introspectionResponse, confirmedJWK map[string]interface{}, userInfo map[string]interface{}, ctxClaims []string, issuedAt time.Time, expiresAt time.Time) (string, error) {
	signingKey, err := loadSigningKey(cfg)
	if err != nil {
		return "", err
	}
	jti, err := randomICTJTI()
	if err != nil {
		return "", err
	}
	if len(confirmedJWK) == 0 {
		return "", errors.New("confirmed public JWK is required for ICT cnf.jwk")
	}

	claims := jwt.MapClaims{
		"iss": cfg.Issuer,
		"sub": introspection.Sub,
		"iat": issuedAt.Unix(),
		"nbf": issuedAt.Unix(),
		"exp": expiresAt.Unix(),
		"jti": jti,
		"cnf": map[string]interface{}{
			"jwk": confirmedJWK,
		},
	}
	if clientID != "" {
		claims["client_id"] = clientID
	}
	if aud != "" {
		claims["aud"] = aud
	}
	if len(ctxClaims) > 0 {
		claims["ctx"] = ctxClaims
	}
	for key, value := range userInfo {
		if _, exists := claims[key]; !exists {
			claims[key] = value
		}
	}

	token := jwt.NewWithClaims(signingMethod(cfg.Algorithm), claims)
	token.Header["kid"] = cfg.KeyID
	token.Header["typ"] = "jwt+ict"
	return token.SignedString(signingKey)
}

func loadSigningKey(cfg *AppConfiguration) (interface{}, error) {
	pemData, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return nil, err
	}

	switch cfg.Algorithm {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		return jwt.ParseRSAPrivateKeyFromPEM(pemData)
	case "ES256", "ES384", "ES512":
		return jwt.ParseECPrivateKeyFromPEM(pemData)
	case "EdDSA":
		return jwt.ParseEdPrivateKeyFromPEM(pemData)
	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", cfg.Algorithm)
	}
}

func signingMethod(alg string) jwt.SigningMethod {
	switch alg {
	case "RS256":
		return jwt.SigningMethodRS256
	case "RS384":
		return jwt.SigningMethodRS384
	case "RS512":
		return jwt.SigningMethodRS512
	case "PS256":
		return jwt.SigningMethodPS256
	case "PS384":
		return jwt.SigningMethodPS384
	case "PS512":
		return jwt.SigningMethodPS512
	case "ES256":
		return jwt.SigningMethodES256
	case "ES384":
		return jwt.SigningMethodES384
	case "ES512":
		return jwt.SigningMethodES512
	case "EdDSA":
		return jwt.SigningMethodEdDSA
	default:
		return jwt.SigningMethodRS256
	}
}

func oauthError(code int, errCode string, description string) ImplResponse {
	return Response(code, TokenResponseError{
		Error:            errCode,
		ErrorDescription: description,
	})
}

func doJSONRequest(req *http.Request) (ImplResponse, error) {
	httpResp, err := upstreamHTTPClient.Do(req)
	if err != nil {
		return Response(http.StatusInternalServerError, ErrorStatus{
			Error:            "server_error",
			ErrorDescription: err.Error(),
		}), nil
	}
	defer httpResp.Body.Close()

	var body interface{}
	if err := json.NewDecoder(httpResp.Body).Decode(&body); err != nil {
		body = map[string]interface{}{
			"error":             "server_error",
			"error_description": err.Error(),
		}
	}
	return Response(httpResp.StatusCode, body), nil
}

func publicKeyFromJWK(jwk map[string]interface{}) (interface{}, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "EC":
		crv, _ := jwk["crv"].(string)
		xStr, okX := jwk["x"].(string)
		yStr, okY := jwk["y"].(string)
		if !okX || !okY || strings.TrimSpace(xStr) == "" || strings.TrimSpace(yStr) == "" {
			return nil, errors.New("ec jwk missing x or y coordinate")
		}
		xBytes, err := decodeBase64URLField(xStr)
		if err != nil {
			return nil, err
		}
		yBytes, err := decodeBase64URLField(yStr)
		if err != nil {
			return nil, err
		}
		curve, err := ellipticCurveFromName(crv)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("ec jwk public key point is not on curve")
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		}, nil
	case "RSA":
		nStr, okN := jwk["n"].(string)
		eStr, okE := jwk["e"].(string)
		if !okN || !okE || strings.TrimSpace(nStr) == "" || strings.TrimSpace(eStr) == "" {
			return nil, errors.New("rsa jwk missing n or e parameter")
		}
		nBytes, err := decodeBase64URLField(nStr)
		if err != nil {
			return nil, err
		}
		eBytes, err := decodeBase64URLField(eStr)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 + int(b)
		}
		if len(nBytes) == 0 || e <= 1 {
			return nil, errors.New("invalid rsa jwk modulus or exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: e,
		}, nil
	case "OKP":
		crv, _ := jwk["crv"].(string)
		if crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", crv)
		}
		xStr, okX := jwk["x"].(string)
		if !okX || strings.TrimSpace(xStr) == "" {
			return nil, errors.New("okp jwk missing x parameter")
		}
		xBytes, err := decodeBase64URLField(xStr)
		if err != nil {
			return nil, err
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(xBytes))
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("unsupported jwk key type %q", kty)
	}
}

func jwkThumbprint(jwk map[string]interface{}) (string, error) {
	canonical, err := canonicalJWK(jwk)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func trimJWKEncoding(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), "=")
}

func sanitizePublicJWK(jwk map[string]interface{}, fallbackKID string) (map[string]interface{}, error) {
	kty, _ := jwk["kty"].(string)
	kid, _ := jwk["kid"].(string)
	kid = strings.TrimSpace(kid)
	if kid == "" {
		kid = fallbackKID
	}
	switch kty {
	case "EC":
		crv, okCrv := jwk["crv"].(string)
		xRaw, okX := jwk["x"].(string)
		yRaw, okY := jwk["y"].(string)
		x := trimJWKEncoding(xRaw)
		y := trimJWKEncoding(yRaw)
		if !okCrv || !okX || !okY || crv == "" || x == "" || y == "" {
			return nil, errors.New("ec jwk missing crv, x, or y")
		}
		out := map[string]interface{}{
			"kty": "EC",
			"crv": crv,
			"x":   x,
			"y":   y,
		}
		if kid != "" {
			out["kid"] = kid
		}
		return out, nil
	case "RSA":
		nRaw, okN := jwk["n"].(string)
		eRaw, okE := jwk["e"].(string)
		n := trimJWKEncoding(nRaw)
		e := trimJWKEncoding(eRaw)
		if !okN || !okE || n == "" || e == "" {
			return nil, errors.New("rsa jwk missing n or e")
		}
		out := map[string]interface{}{
			"kty": "RSA",
			"n":   n,
			"e":   e,
		}
		if kid != "" {
			out["kid"] = kid
		}
		return out, nil
	case "OKP":
		crv, okCrv := jwk["crv"].(string)
		xRaw, okX := jwk["x"].(string)
		x := trimJWKEncoding(xRaw)
		if !okCrv || !okX || crv == "" || x == "" {
			return nil, errors.New("okp jwk missing crv or x")
		}
		out := map[string]interface{}{
			"kty": "OKP",
			"crv": crv,
			"x":   x,
		}
		if kid != "" {
			out["kid"] = kid
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported jwk key type %q", kty)
	}
}

func canonicalJWK(jwk map[string]interface{}) (string, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "EC":
		crv, okCrv := jwk["crv"].(string)
		xRaw, okX := jwk["x"].(string)
		yRaw, okY := jwk["y"].(string)
		x := trimJWKEncoding(xRaw)
		y := trimJWKEncoding(yRaw)
		if !okCrv || !okX || !okY || crv == "" || x == "" || y == "" {
			return "", errors.New("ec jwk missing crv, x, or y")
		}
		return fmt.Sprintf("{\"crv\":\"%s\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", crv, x, y), nil
	case "RSA":
		eRaw, okE := jwk["e"].(string)
		nRaw, okN := jwk["n"].(string)
		e := trimJWKEncoding(eRaw)
		n := trimJWKEncoding(nRaw)
		if !okE || !okN || e == "" || n == "" {
			return "", errors.New("rsa jwk missing e or n")
		}
		return fmt.Sprintf("{\"e\":\"%s\",\"kty\":\"RSA\",\"n\":\"%s\"}", e, n), nil
	case "OKP":
		crv, okCrv := jwk["crv"].(string)
		xRaw, okX := jwk["x"].(string)
		x := trimJWKEncoding(xRaw)
		if !okCrv || !okX || crv == "" || x == "" {
			return "", errors.New("okp jwk missing crv or x")
		}
		return fmt.Sprintf("{\"crv\":\"%s\",\"kty\":\"OKP\",\"x\":\"%s\"}", crv, x), nil
	default:
		return "", fmt.Errorf("unsupported jwk key type %q", kty)
	}
}

func ellipticCurveFromName(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported elliptic curve %q", name)
	}
}
