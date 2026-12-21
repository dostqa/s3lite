// Package sigv4 реализует проверку подлинности HTTP-запросов
// с использованием AWS Signature Version 4.
//
// Пакет предоставляет средства для разбора параметров аутентификации,
// а также проверяет корректность подписи
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dostqa/s3lite/errs"
)

const (
	AWS4HMACSHA256 = "AWS4-HMAC-SHA256"
	clockSkew      = 87600 * time.Hour

	amzDateFmt = "20060102"
	isoDateFmt = "20060102T150405Z"
	service    = "s3"
	terminator = "aws4_request"
)

type Lookup func(accessKey string) (secretKey string, found bool)

func NewVerifier(lookup Lookup) *Verifier {
	return &Verifier{
		now:    time.Now().UTC,
		lookup: lookup,
	}
}

type Verifier struct {
	now    func() time.Time
	lookup Lookup
}

func (v *Verifier) Verify(r *http.Request) (*Authorization, error) {
	auth, err := parseAuthHeader(r)
	if err != nil {
		return nil, fmt.Errorf("failed to parse: %w", err)
	}

	query := canonicalQuery(r)

	headers, err := canonicalHeaders(r, auth.SignedHeaders)
	if err != nil {
		return nil, fmt.Errorf("failed to canonize headers: %w", err)
	}

	canonicalRequest := canonicalRequest(
		r.Method,
		r.URL.EscapedPath(),
		query,
		headers,
		strings.Join(auth.SignedHeaders, ";"),
		auth.PayloadHash,
	)

	stringToSign, err := v.stringToSign(
		r.Header.Get("X-Amz-Date"),
		auth.Credential,
		canonicalRequest,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to sign string to sign: %w", err)
	}

	secretKey, found := v.lookup(auth.Credential.AccessKey)
	if !found {
		return nil, fmt.Errorf("failed to get secret key: %w", errs.ErrNotFound)
	}

	computed := sign(stringToSign, signingKey(secretKey, auth.Credential))

	expected, err := hex.DecodeString(auth.Signature)
	if err != nil {
		return nil, errs.ErrInvalidSignature
	}

	if !hmac.Equal(expected, computed) {
		return nil, errs.ErrSignatureMismatch
	}

	return auth, nil
}

func (v *Verifier) stringToSign(
	headerDate string,
	credential Credential,
	canonicalRequest string,
) (string, error) {
	var b strings.Builder

	b.WriteString(AWS4HMACSHA256)
	b.WriteByte('\n')

	if err := v.validateDates(headerDate, credential.Date); err != nil {
		return "", fmt.Errorf("failed to validate request date: %w", err)
	}

	b.WriteString(headerDate)
	b.WriteByte('\n')

	b.WriteString(credential.Scope())
	b.WriteByte('\n')

	hash := sha256.Sum256([]byte(canonicalRequest))
	b.WriteString(hex.EncodeToString(hash[:]))

	return b.String(), nil
}

func (v *Verifier) validateDates(headerDate, credDate string) error {

	requestDate, err := time.Parse(isoDateFmt, headerDate)
	if err != nil {
		return fmt.Errorf("x-amz-date must match format YYYYMMDDTHHMMSSZ: %w", errs.ErrInvalidFormat)
	}

	if requestDate.Format("20060102") != credDate {
		return fmt.Errorf("x-amz-date must match credential date: %w", errs.ErrInvalidFormat)
	}

	if delta := v.now().Sub(requestDate).Abs(); delta > clockSkew {
		return errs.ErrRequestExpired
	}

	return nil
}

func sign(stringToSign string, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(stringToSign))
	return mac.Sum(nil)
}

func signingKey(secretKey string, creds Credential) []byte {
	hmacSHA256 := func(key []byte, data string) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(data))
		return mac.Sum(nil)
	}

	kDate := hmacSHA256([]byte("AWS4"+secretKey), creds.Date)
	kRegion := hmacSHA256(kDate, creds.Region)
	kService := hmacSHA256(kRegion, creds.Service)

	return hmacSHA256(kService, creds.Terminator)
}
