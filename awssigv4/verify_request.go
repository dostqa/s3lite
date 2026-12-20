// Package awssigv4 реализует проверку подлинности HTTP-запросов
// с использованием AWS Signature Version 4.
//
// Пакет предоставляет средства для разбора параметров аутентификации,
// построения Canonical Request и String to Sign, а также проверки подписи.
package awssigv4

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
	XAmzDateHeader          = "x-amz-date"
	UnsignedPayload         = "UNSIGNED-PAYLOAD"
	XAmzContentSha256Header = "x-amz-content-sha256"
	AuthorizationHeader     = "Authorization"
	maxClockSkew            = 87600 * time.Hour
)

type KeyProvider interface {
	GetKeyByID(id string) (string, error)
}

func VerifyRequest(
	r *http.Request,
	keyProvider KeyProvider,
) error {
	auth, err := ParseAWS4HMACSHA256(r.Header.Get(AuthorizationHeader), r.Header.Get(XAmzContentSha256Header))
	if err != nil {
		return fmt.Errorf("failed to parse: %w", err)
	}

	secretKey, err := keyProvider.GetKeyByID(auth.Credential.AccessKeyID)
	if err != nil {
		return fmt.Errorf("failed to get secret key: %w", err)
	}

	canonicalRequest, err := CanonicalRequest(CanonicalRequestParams{
		Host:          r.Host,
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         r.URL.Query(),
		SignedHeaders: auth.SignedHeaders,
		Header:        r.Header,
		Body:          r.Body,
		ContentSHA256: auth.ContentSHA256,
	})
	if err != nil {
		return fmt.Errorf("failed to build canonical request: %w", err)
	}

	stringToSign, err := StringToSign(StringToSignParams{
		CanonicalRequest:    canonicalRequest,
		Credentials:         auth.Credential,
		XAmzDateHeaderValue: r.Header.Get(XAmzDateHeader),
	})
	if err != nil {
		return fmt.Errorf("failed to sign string to sign: %w", err)
	}

	computedSignature := sign(stringToSign, signingKey(secretKey, auth.Credential))

	signature, err := hex.DecodeString(auth.Signature)
	if err != nil {
		return errs.ErrInvalidSignature
	}

	if !hmac.Equal(signature, computedSignature) {
		return errs.ErrSignatureMismatch
	}

	return nil
}

func sign(stringToSign string, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(stringToSign))
	return mac.Sum(nil)
}

func signingKey(
	secretKey string,
	creds CredentialScope,
) []byte {
	hmacSHA256 := func(key []byte, data string) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(data))
		return mac.Sum(nil)
	}

	kDate := hmacSHA256(
		[]byte("AWS4"+secretKey),
		creds.Date,
	)

	kRegion := hmacSHA256(kDate, creds.Region)
	kService := hmacSHA256(kRegion, creds.Service)

	return hmacSHA256(kService, creds.RequestTerminator)
}

type StringToSignParams struct {
	CanonicalRequest    string
	Credentials         CredentialScope
	XAmzDateHeaderValue string
}

func StringToSign(
	params StringToSignParams,
) (string, error) {
	var builder strings.Builder

	builder.WriteString(AWS4HMACSHA256)
	builder.WriteByte('\n')

	if err := validateRequestDate(params.Credentials, params.XAmzDateHeaderValue); err != nil {
		return "", fmt.Errorf("failed to validate request date: %w", err)
	}

	builder.WriteString(params.XAmzDateHeaderValue)
	builder.WriteByte('\n')

	builder.WriteString(params.Credentials.String())
	builder.WriteByte('\n')

	hash := sha256.Sum256([]byte(params.CanonicalRequest))
	builder.WriteString(hex.EncodeToString(hash[:]))

	return builder.String(), nil
}

func validateRequestDate(creds CredentialScope, XAmzDateHeaderValue string) error {
	const awsDateFormat = "20060102T150405Z"

	requestDate, err := time.Parse(awsDateFormat, XAmzDateHeaderValue)
	if err != nil {
		return fmt.Errorf("X-Amz-Date must match format YYYYMMDDTHHMMSSZ: %w", errs.ErrInvalidFormat)
	}

	if requestDate.Format("20060102") != creds.Date {
		return fmt.Errorf("X-Amz-Date does not match Credential Scope date: %w", errs.ErrInvalidFormat)
	}

	if delta := time.Since(requestDate); delta > maxClockSkew ||
		delta < -maxClockSkew {
		return errs.ErrRequestExpired
	}

	return nil
}
