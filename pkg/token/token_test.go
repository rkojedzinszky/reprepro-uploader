package token_test

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rkojedzinszky/reprepro-uploader/pkg/token"
)

func genKey() (key []byte) {
	key = make([]byte, 32)

	rand.Read(key)

	return
}

type testtoken struct {
	token.EmbedJWTClaims

	Userid   int
	Username string
}

func TestData(t *testing.T) {
	key := genKey()

	enc := token.MustNewEncoder(key)
	te := testtoken{Userid: 5, Username: "user"}
	tokenstring, err := enc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key)
	td := testtoken{}
	err = dec.Decode(tokenstring, &td)
	if err != nil {
		t.Error(err)
	}

	if td.Userid != te.Userid {
		t.Error("Expected decoded Userid to match")
	}

	if td.Username != te.Username {
		t.Error("Expected decoded Username to match")
	}
}

func TestEncoderWithAgeSetsAllTimeFields(t *testing.T) {
	key := genKey()

	enc := token.MustNewEncoder(key, token.EncoderWithAge(5*time.Second))
	te := testtoken{}
	tokenstring, err := enc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(
		key,
		token.DecoderWithTime(),
		token.DecoderWithMaxAge(10*time.Second),
		token.DecoderWithLeeway(2*time.Second),
	)
	td := testtoken{}
	if err = dec.Decode(tokenstring, &td); err != nil {
		t.Fatal(err)
	}

	claims := td.GetClaims()
	if claims.IssuedAt == nil {
		t.Fatal("expected iat claim")
	}
	if claims.NotBefore == nil {
		t.Fatal("expected nbf claim")
	}
	if claims.Expiry == nil {
		t.Fatal("expected exp claim")
	}
	if !claims.IssuedAt.Time().Equal(claims.NotBefore.Time()) {
		t.Errorf("expected iat %v to equal nbf %v", claims.IssuedAt.Time(), claims.NotBefore.Time())
	}
	if got := claims.Expiry.Time().Sub(claims.IssuedAt.Time()); got != 5*time.Second {
		t.Errorf("expected token lifetime 5s, got %v", got)
	}
}

func TestExpiry(t *testing.T) {
	key := genKey()

	enc := token.MustNewEncoder(key, token.EncoderWithAge(5*time.Second))
	te := testtoken{}
	tokenstring, err := enc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key, token.DecoderWithTime())
	td := testtoken{}
	if err = dec.Decode(tokenstring, &td); err != nil {
		t.Error(err)
	}

	expiredAt := time.Now().Add(-3 * time.Second)
	expiredEnc := token.MustNewEncoder(key, func(c *jwt.Claims) {
		c.IssuedAt = jwt.NewNumericDate(expiredAt.Add(-10 * time.Second))
		c.NotBefore = jwt.NewNumericDate(expiredAt.Add(-10 * time.Second))
		c.Expiry = jwt.NewNumericDate(expiredAt)
	})
	expiredToken, err := expiredEnc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	td = testtoken{}
	err = dec.Decode(expiredToken, &td)
	if !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("expected jwt.ErrExpired, got %v", err)
	}

	leewayDec := token.MustNewDecoder(key, token.DecoderWithTime(), token.DecoderWithLeeway(5*time.Second))
	td = testtoken{}
	if err = leewayDec.Decode(expiredToken, &td); err != nil {
		t.Error(err)
	}

	shortLeewayDec := token.MustNewDecoder(key, token.DecoderWithTime(), token.DecoderWithLeeway(time.Second))
	td = testtoken{}
	err = shortLeewayDec.Decode(expiredToken, &td)
	if !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("expected jwt.ErrExpired, got %v", err)
	}
}

func TestMissingExpiryRejected(t *testing.T) {
	key := genKey()

	enc := token.MustNewEncoder(key)
	te := testtoken{}
	tokenstring, err := enc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key, token.DecoderWithTime())
	td := testtoken{}
	err = dec.Decode(tokenstring, &td)
	if !errors.Is(err, token.ErrInvalidToken) {
		t.Errorf("expected ErrInvalidToken, got %v", err)
	}
}

func TestMaxTokenAge(t *testing.T) {
	key := genKey()
	te := testtoken{}

	dec := token.MustNewDecoder(key, token.DecoderWithTime(), token.DecoderWithMaxAge(10*time.Second))

	validEnc := token.MustNewEncoder(key, token.EncoderWithAge(5*time.Second))
	validToken, err := validEnc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	td := testtoken{}
	if err = dec.Decode(validToken, &td); err != nil {
		t.Error(err)
	}

	longEnc := token.MustNewEncoder(key, token.EncoderWithAge(30*time.Second))
	longToken, err := longEnc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	td = testtoken{}
	err = dec.Decode(longToken, &td)
	if !errors.Is(err, token.ErrInvalidTTL) {
		t.Errorf("expected ErrInvalidTTL, got %v", err)
	}

	maxAgeOnlyDec := token.MustNewDecoder(key, token.DecoderWithMaxAge(10*time.Second))
	td = testtoken{}
	err = maxAgeOnlyDec.Decode(longToken, &td)
	if !errors.Is(err, token.ErrInvalidTTL) {
		t.Errorf("expected ErrInvalidTTL, got %v", err)
	}
}

func TestIssuer(t *testing.T) {
	key := genKey()

	// Have to go backwards enough to fail VaidateWithLeeway
	enc := token.MustNewEncoder(key, token.EncoderWithIssuer("test"))
	te := testtoken{}
	tokenstring, err := enc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key, token.DecoderWithIssuer("test"))
	td := testtoken{}
	err = dec.Decode(tokenstring, &td)
	if err != nil {
		t.Error(err)
	}

	dec = token.MustNewDecoder(key, token.DecoderWithIssuer("test2"))
	td = testtoken{}
	err = dec.Decode(tokenstring, &td)
	if err != jwt.ErrInvalidIssuer {
		t.Error("expected jwt.ErrInvalidIssuer")
	}
}

func TestSubject(t *testing.T) {
	key := genKey()

	// Have to go backwards enough to fail VaidateWithLeeway
	enc := token.MustNewEncoder(key, token.EncoderWithSubject("test"))
	te := testtoken{}
	tokenstring, err := enc.Encode(&te)
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key, token.DecoderWithSubject("test"))
	td := testtoken{}
	err = dec.Decode(tokenstring, &td)
	if err != nil {
		t.Error(err)
	}

	dec = token.MustNewDecoder(key, token.DecoderWithSubject("test2"))
	td = testtoken{}
	err = dec.Decode(tokenstring, &td)
	if err != jwt.ErrInvalidSubject {
		t.Error("expected jwt.ErrInvalidSubject")
	}
}

func TestUnsupportedJWEAlgorithm(t *testing.T) {
	key := genKey()

	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{
			Algorithm:  jose.PBES2_HS256_A128KW,
			Key:        key,
			PBES2Count: 1,
			PBES2Salt:  []byte("0123456789abcdef"),
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	tokenstring, err := jwt.Encrypted(enc).Claims(&testtoken{}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key)
	td := testtoken{}
	if err := dec.Decode(tokenstring, &td); err == nil {
		t.Error("expected PBES2 token to be rejected")
	}
}

func TestA256GCMKWAccepted(t *testing.T) {
	key := genKey()

	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.A256GCMKW, Key: key},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	tokenstring, err := jwt.Encrypted(enc).Claims(&testtoken{}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key)
	td := testtoken{}
	if err := dec.Decode(tokenstring, &td); err != nil {
		t.Error(err)
	}
}

func TestUnsupportedCompressionRejected(t *testing.T) {
	key := genKey()

	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.A256GCMKW, Key: key},
		&jose.EncrypterOptions{Compression: jose.DEFLATE},
	)
	if err != nil {
		t.Fatal(err)
	}

	tokenstring, err := jwt.Encrypted(enc).Claims(&testtoken{}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	dec := token.MustNewDecoder(key)
	td := testtoken{}
	if err := dec.Decode(tokenstring, &td); err == nil {
		t.Error("expected compressed token to be rejected")
	}
}

func TestFullSerializationRejected(t *testing.T) {
	key := genKey()

	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.A256GCMKW, Key: key},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := enc.Encrypt([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	tokenstring := encrypted.FullSerialize()

	dec := token.MustNewDecoder(key)
	td := testtoken{}
	if err := dec.Decode(tokenstring, &td); err == nil {
		t.Error("expected full JWE serialization to be rejected")
	}
}

func TestOversizedTokenRejected(t *testing.T) {
	key := genKey()
	dec := token.MustNewDecoder(key)
	td := testtoken{}

	if err := dec.Decode(strings.Repeat("a", 10*1024), &td); err == nil {
		t.Error("expected oversized token to be rejected")
	}
}

func TestUnsupportedPBES2ParametersRejectedBeforeDecryption(t *testing.T) {
	key := genKey()
	dec := token.MustNewDecoder(key)
	td := testtoken{}

	header := base64.RawURLEncoding.EncodeToString([]byte(
		`{"alg":"PBES2-HS512+A256KW","enc":"A256GCM","p2c":9223372036854775807,"p2s":"AAAA","iv":"AAAA","tag":"AAAA"}`,
	))
	tokenstring := header + ".AAAA.AAAA.AAAA.AAAA"

	done := make(chan error, 1)
	go func() {
		done <- dec.Decode(tokenstring, &td)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Error("expected PBES2 token to be rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PBES2 token was not rejected before expensive processing")
	}
}
