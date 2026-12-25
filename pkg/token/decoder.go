package token

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	headerEncryption = "enc"
	headerIV         = "iv"
	headerTag        = "tag"
)

var allowedProtectedHeaders = map[string]struct{}{
	"alg": {},
	"enc": {},
	"iv":  {},
	"tag": {},
}

var allowedKeyAlgorithms = map[string]jose.KeyAlgorithm{
	string(jose.DIRECT):    jose.DIRECT,
	string(jose.A256GCMKW): jose.A256GCMKW,
}

const (
	maxTokenLength = 4 * 1024

	expectedContentEncryption = jose.A256GCM
)

// DecoderOptions configures token validation
type DecoderOptions struct {
	Expected jwt.Expected
	Leeway   time.Duration
	MaxAge   time.Duration
}

// DecoderOpts represents options applied to each token
type DecoderOpts func(*DecoderOptions)

// Decoder decodes a token into DataWithClaims
type Decoder interface {
	Decode(string, DataWithClaims, ...DecoderOpts) error
}

// DecoderWithIssuer will expect Issuer to match
func DecoderWithIssuer(issuer string) DecoderOpts {
	return func(o *DecoderOptions) {
		o.Expected.Issuer = issuer
	}
}

// DecoderWithSubject will expect Subject to match
func DecoderWithSubject(subject string) DecoderOpts {
	return func(o *DecoderOptions) {
		o.Expected.Subject = subject
	}
}

// DecoderWithTime will expect claim to be valid in current time
func DecoderWithTime() DecoderOpts {
	return func(o *DecoderOptions) {
		o.Expected.Time = time.Now()
	}
}

// DecoderWithLeeway allows the given clock skew when validating time claims
func DecoderWithLeeway(leeway time.Duration) DecoderOpts {
	return func(o *DecoderOptions) {
		o.Leeway = leeway
	}
}

// DecoderWithMaxAge limits how far in the future tokens may expire
func DecoderWithMaxAge(maxAge time.Duration) DecoderOpts {
	return func(o *DecoderOptions) {
		o.MaxAge = maxAge
	}
}

type jwedecoder struct {
	key interface{}

	opts []DecoderOpts
}

// NewDecoder returns a new JWE decoder
func NewDecoder(key []byte, opts ...DecoderOpts) (Decoder, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, ErrInvalidKey
	}

	return jwedecoder{
		key:  key,
		opts: opts,
	}, nil
}

// MustNewDecoder returns a new JWE decoder, panics on error
func MustNewDecoder(key []byte, opts ...DecoderOpts) Decoder {
	enc, err := NewDecoder(key, opts...)

	if err != nil {
		panic(err)
	}

	return enc
}

// Decode validates the token and decodes into data
// data should only be trusted if returned error is nil
func (j jwedecoder) Decode(token string, data DataWithClaims, opts ...DecoderOpts) error {
	if err := validateTokenFormat(token); err != nil {
		return err
	}

	object, err := jwt.ParseEncrypted(
		token,
		[]jose.KeyAlgorithm{jose.A256GCMKW, jose.DIRECT},
		[]jose.ContentEncryption{expectedContentEncryption},
	)
	if err != nil {
		return err
	}

	if err := validateTokenHeaders(object); err != nil {
		return err
	}

	if err := object.Claims(j.key, data); err != nil {
		return err
	}

	options := DecoderOptions{}

	for _, opt := range j.opts {
		opt(&options)
	}
	for _, opt := range opts {
		opt(&options)
	}

	if options.MaxAge > 0 && options.Expected.Time.IsZero() {
		options.Expected.Time = time.Now()
	}

	claims := data.GetClaims()
	if !options.Expected.Time.IsZero() {
		if err := validateTokenLifetime(claims, options); err != nil {
			return err
		}
	}

	return claims.ValidateWithLeeway(options.Expected, options.Leeway)
}

func validateTokenLifetime(claims *jwt.Claims, options DecoderOptions) error {
	if claims.Expiry == nil {
		return fmt.Errorf("%w: missing exp claim", ErrInvalidToken)
	}

	expiry := claims.Expiry.Time()
	if options.MaxAge > 0 && expiry.After(options.Expected.Time.Add(options.MaxAge)) {
		return fmt.Errorf("%w: token expires too far in the future", ErrInvalidTTL)
	}

	if claims.IssuedAt != nil {
		issuedAt := claims.IssuedAt.Time()
		if expiry.Before(issuedAt) {
			return fmt.Errorf("%w: token expires before it was issued", ErrInvalidTTL)
		}
		if options.MaxAge > 0 && expiry.Sub(issuedAt) > options.MaxAge {
			return fmt.Errorf("%w: token lifetime exceeds maximum", ErrInvalidTTL)
		}
	}

	return nil
}

func validateTokenFormat(token string) error {
	if len(token) == 0 || len(token) > maxTokenLength {
		return fmt.Errorf("%w: invalid length", ErrInvalidToken)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return fmt.Errorf("%w: token must use compact JWE serialization", ErrInvalidToken)
	}

	for i, part := range parts {
		if part == "" {
			if i == 1 {
				continue
			}
			return fmt.Errorf("%w: empty JWE segment", ErrInvalidToken)
		}

		for j := 0; j < len(part); j++ {
			c := part[j]
			if !((c >= 'A' && c <= 'Z') ||
				(c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') ||
				c == '-' || c == '_') {
				return fmt.Errorf("%w: invalid character in JWE", ErrInvalidToken)
			}
		}
	}

	protected, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("%w: invalid protected header: %v", ErrInvalidToken, err)
	}

	var header map[string]json.RawMessage
	if err := json.Unmarshal(protected, &header); err != nil {
		return fmt.Errorf("%w: invalid protected header: %v", ErrInvalidToken, err)
	}

	for key := range header {
		if _, ok := allowedProtectedHeaders[key]; !ok {
			return fmt.Errorf("%w: unsupported JWE header parameter %q", ErrInvalidToken, key)
		}
	}

	var alg, enc string
	if err := json.Unmarshal(header["alg"], &alg); err != nil {
		return fmt.Errorf("%w: unsupported key algorithm", ErrUnsupportedAlgorithm)
	}
	keyAlg, ok := allowedKeyAlgorithms[alg]
	if !ok {
		return fmt.Errorf("%w: unsupported key algorithm %q", ErrUnsupportedAlgorithm, alg)
	}
	if err := json.Unmarshal(header["enc"], &enc); err != nil || enc != string(expectedContentEncryption) {
		return fmt.Errorf("%w: unsupported content encryption", ErrUnsupportedAlgorithm)
	}

	switch keyAlg {
	case jose.DIRECT:
		if parts[1] != "" {
			return fmt.Errorf("%w: direct encryption must not include encrypted key", ErrInvalidToken)
		}
		for _, required := range []string{headerIV, headerTag} {
			if _, ok := header[required]; ok {
				return fmt.Errorf("%w: unsupported JWE header parameter %q", ErrInvalidToken, required)
			}
		}
	case jose.A256GCMKW:
		if parts[1] == "" {
			return fmt.Errorf("%w: missing encrypted key", ErrInvalidToken)
		}
		for _, required := range []string{headerIV, headerTag} {
			if _, ok := header[required]; !ok {
				return fmt.Errorf("%w: missing JWE header parameter %q", ErrInvalidToken, required)
			}
		}
	}

	return nil
}

func validateTokenHeaders(object *jwt.JSONWebToken) error {
	if len(object.Headers) != 1 {
		return fmt.Errorf("%w: expected exactly one JWE header", ErrInvalidToken)
	}

	header := object.Headers[0]
	keyAlg, ok := allowedKeyAlgorithms[header.Algorithm]
	if !ok {
		return fmt.Errorf("%w: unsupported key algorithm %q", ErrUnsupportedAlgorithm, header.Algorithm)
	}
	if header.KeyID != "" || header.JSONWebKey != nil || header.Nonce != "" {
		return fmt.Errorf("%w: unsupported JWE header parameters", ErrInvalidToken)
	}

	enc, ok := header.ExtraHeaders[jose.HeaderKey(headerEncryption)].(string)
	if !ok || enc != string(expectedContentEncryption) {
		return fmt.Errorf("%w: unsupported content encryption", ErrUnsupportedAlgorithm)
	}

	allowedExtraHeaders := map[jose.HeaderKey]struct{}{
		jose.HeaderKey(headerEncryption): {},
	}

	if keyAlg == jose.A256GCMKW {
		for _, required := range []string{headerIV, headerTag} {
			if _, ok := header.ExtraHeaders[jose.HeaderKey(required)]; !ok {
				return fmt.Errorf("%w: missing JWE header parameter %q", ErrInvalidToken, required)
			}
			allowedExtraHeaders[jose.HeaderKey(required)] = struct{}{}
		}
	}

	for key := range header.ExtraHeaders {
		if _, ok := allowedExtraHeaders[key]; !ok {
			return fmt.Errorf("%w: unsupported JWE header parameter %q", ErrInvalidToken, key)
		}
	}

	return nil
}
