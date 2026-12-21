package sigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dostqa/s3lite/errs"
)

type Authorization struct {
	alg           string
	Credential    Credential
	SignedHeaders []string
	Signature     string
	PayloadHash   string
}

func (a *Authorization) Algorithm() string {
	return a.alg
}

type Credential struct {
	AccessKey  string
	Date       string
	Region     string
	Service    string
	Terminator string
}

func (s Credential) Scope() string {
	return s.Date + "/" + s.Region + "/" + s.Service + "/" + s.Terminator
}

// parseAuthHeader разбирает параметры заголовка Authorization,
// использующего алгоритм AWS4-HMAC-SHA256.
func parseAuthHeader(r *http.Request) (*Authorization, error) {
	alg, rawParams, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || alg != "AWS4-HMAC-SHA256" {
		return nil, errors.New("algorithm must be aws4-hmac-sha256")
	}

	params := strings.Split(rawParams, ",")
	rawCredential, rawSignedHeaders, signature, err := parseAuthParams(params)
	if err != nil {
		return nil, fmt.Errorf("failed to parse auth params: %w", err)
	}

	credential, err := parseCredential(rawCredential)
	if err != nil {
		return nil, fmt.Errorf("failed to parse credentials scope: %w", err)
	}

	signedHeaders, err := parseSignedHeaders(rawSignedHeaders)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signed headers scope: %w", err)
	}

	hash := r.Header.Get("X-Amz-Content-Sha256")
	if err = validatePayloadHash(hash); err != nil {
		return nil, fmt.Errorf("header x-amz-content-sha256 is invalid: %w", err)
	}

	return &Authorization{
		alg:           "AWS4-HMAC-SHA256",
		Credential:    credential,
		SignedHeaders: signedHeaders,
		Signature:     signature,
		PayloadHash:   hash,
	}, nil
}

// parseAuthParams извлекает Credential, SignedHeaders и Signature
// из списка параметров заголовка Authorization.
func parseAuthParams(params []string) (credential string, signedHeaders string, signature string, err error) {
	if len(params) != 3 {
		err = fmt.Errorf("the number of parameters must be three: %w", errs.ErrInvalidFormat)
		return
	}

	for _, p := range params {
		p = strings.TrimSpace(p)

		name, value, ok := strings.Cut(p, "=")
		if !ok {
			err = fmt.Errorf("the name and value must be separated by =: %w", errs.ErrInvalidFormat)
			return
		}

		switch name {
		case "Credential":
			credential = value

		case "SignedHeaders":
			signedHeaders = value

		case "Signature":
			signature = value

		default:
			err = fmt.Errorf("unknown parameter name: %w", errs.ErrInvalidFormat)
			return
		}
	}

	if credential == "" || signedHeaders == "" || signature == "" {
		err = fmt.Errorf("one of parameters is empty: %w", errs.ErrInvalidFormat)
		return
	}

	return
}

// parseCredential разбирает Credential из заголовка Authorization.
func parseCredential(rawScope string) (Credential, error) {
	parts := strings.Split(rawScope, "/")
	if len(parts) != 5 {
		return Credential{}, errs.ErrInvalidFormat
	}

	if _, err := time.Parse(amzDateFmt, parts[1]); err != nil {
		return Credential{}, errs.ErrInvalidFormat
	}

	if parts[3] != service {
		return Credential{}, errs.ErrInvalidFormat
	}

	if parts[4] != terminator {
		return Credential{}, errs.ErrInvalidFormat
	}

	return Credential{
		AccessKey:  parts[0],
		Date:       parts[1],
		Region:     parts[2],
		Service:    parts[3],
		Terminator: parts[4],
	}, nil
}

// parseSignedHeaders разбирает список подписанных заголовков
func parseSignedHeaders(rawHeaders string) ([]string, error) {
	signedHeaders := strings.Split(rawHeaders, ";")

	seen := make(map[string]struct{}, len(signedHeaders))

	for i, h := range signedHeaders {
		if h == "" {
			return nil, errs.ErrInvalidFormat
		}

		if _, exists := seen[h]; exists {
			return nil, errs.ErrInvalidFormat
		}

		seen[h] = struct{}{}

		signedHeaders[i] = strings.ToLower(h)
	}

	return signedHeaders, nil
}

func validatePayloadHash(value string) error {
	if value == "UNSIGNED-PAYLOAD" {
		return nil
	}

	if len(value) != sha256.Size*2 {
		return errs.ErrInvalidFormat
	}

	if _, err := hex.DecodeString(value); err != nil {
		return errs.ErrInvalidFormat
	}

	return nil
}
