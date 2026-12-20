package awssigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dostqa/s3lite/errs"
)

const (
	AWS4HMACSHA256 = "AWS4-HMAC-SHA256"
)

type AWSSigV4Auth struct {
	alg           string
	Credential    CredentialScope
	SignedHeaders []string
	Signature     string
	ContentSHA256 string
}

func (a *AWSSigV4Auth) Algorithm() string {
	return a.alg
}

type CredentialScope struct {
	AccessKeyID       string
	Date              string
	Region            string
	Service           string
	RequestTerminator string
}

func (s CredentialScope) String() string {
	return s.Date + "/" + s.Region + "/" + s.Service + "/" + s.RequestTerminator
}

// ParseAWS4HMACSHA256 разбирает параметры заголовка Authorization,
// использующего алгоритм AWS4-HMAC-SHA256.
//
// Извлекает Credential, SignedHeaders и Signature, после чего разбирает
// Credential Scope и список подписанных заголовков.
func ParseAWS4HMACSHA256(authHeaderVal string, contentSHA256 string) (*AWSSigV4Auth, error) {
	alg, rawParams, ok := strings.Cut(authHeaderVal, " ")
	if !ok || alg != AWS4HMACSHA256 {
		return nil, errors.New("not aws4-hmac-sha256")
	}

	params := strings.Split(rawParams, ",")
	rawCredential, rawSignedHeaders, signature, err := parseAuthParams(params)
	if err != nil {
		return nil, fmt.Errorf("failed to parse auth params: %w", err)
	}

	credential, err := parseCredentialScope(rawCredential)
	if err != nil {
		return nil, fmt.Errorf("failed to parse credentials scope: %w", err)
	}

	signedHeaders, err := parseSignedHeaders(rawSignedHeaders)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signed headers scope: %w", err)
	}

	if err = validateContentSHA256(contentSHA256); err != nil {
		return nil, fmt.Errorf("invalid format of header x-amz-content-sha256: %w", err)
	}

	return &AWSSigV4Auth{
		alg:           AWS4HMACSHA256,
		Credential:    credential,
		SignedHeaders: signedHeaders,
		Signature:     signature,
		ContentSHA256: contentSHA256,
	}, nil
}

// parseAuthParams извлекает Credential, SignedHeaders и Signature
// из списка параметров заголовка Authorization.
//
// Проверяет, что переданы ровно три параметра, каждый из которых
// присутствует только один раз и имеет поддерживаемое имя.
func parseAuthParams(params []string) (
	credential string,
	signedHeaders string,
	signature string,
	err error,
) {
	if len(params) != 3 {
		return "", "", "", fmt.Errorf("the number of parameters must be three: %w", errs.ErrInvalidFormat)
	}

	for i, p := range params {
		params[i] = strings.TrimSpace(p)
	}

	const (
		credentialParamName    = "Credential"
		signedHeadersParamName = "SignedHeaders"
		signatureParamName     = "Signature"
	)

	var (
		credentialFound    bool
		signedHeadersFound bool
		signatureFound     bool
	)

	for _, p := range params {
		name, value, ok := strings.Cut(p, "=")
		if !ok {
			return "", "", "", fmt.Errorf("the name and value must be separated by =: %w", errs.ErrInvalidFormat)
		}

		switch name {
		case credentialParamName:
			if credentialFound {
				return "", "", "", fmt.Errorf("duplicate parameter: %w", errs.ErrInvalidFormat)
			}

			credentialFound = true
			credential = value

		case signedHeadersParamName:
			if signedHeadersFound {
				return "", "", "", fmt.Errorf("duplicate parameter: %w", errs.ErrInvalidFormat)
			}

			signedHeadersFound = true
			signedHeaders = value

		case signatureParamName:
			if signatureFound {
				return "", "", "", fmt.Errorf("duplicate parameter: %w", errs.ErrInvalidFormat)
			}

			signatureFound = true
			signature = value

		default:
			return "", "", "", fmt.Errorf("unknown parameter name: %w", errs.ErrInvalidFormat)
		}
	}

	return
}

// parseCredentialScope разбирает Credential Scope из заголовка Authorization.
//
// Проверяет структуру Scope, формат даты и соответствие Service и
// RequestTerminator ожидаемым значениям для AWS Signature Version 4.
func parseCredentialScope(rawScope string) (CredentialScope, error) {
	const (
		accessKeyID = 0
		date        = 1
		region      = 2
		service     = 3
		request     = 4

		dateFormat = "20060102"
		serviceVal = "s3"
		requestVal = "aws4_request"
	)

	scopeParts := strings.Split(rawScope, "/")
	if len(scopeParts) != 5 {
		return CredentialScope{}, errs.ErrInvalidFormat
	}

	if _, err := time.Parse(dateFormat, scopeParts[1]); err != nil {
		return CredentialScope{}, errs.ErrInvalidFormat
	}

	if scopeParts[service] != serviceVal {
		return CredentialScope{}, errs.ErrInvalidFormat
	}

	if scopeParts[request] != requestVal {
		return CredentialScope{}, errs.ErrInvalidFormat
	}

	return CredentialScope{
		AccessKeyID:       scopeParts[accessKeyID],
		Date:              scopeParts[date],
		Region:            scopeParts[region],
		Service:           scopeParts[service],
		RequestTerminator: scopeParts[request],
	}, nil
}

// parseSignedHeaders разбирает список подписанных заголовков из параметра
// SignedHeaders.
//
// Проверяет, что имена заголовков:
//   - не содержат пустых значений;
//   - записаны в нижнем регистре;
//   - не повторяются;
//   - расположены в лексикографическом порядке.
func parseSignedHeaders(rawHeaders string) ([]string, error) {
	signedHeaders := strings.Split(rawHeaders, ";")

	seen := make(map[string]struct{}, len(signedHeaders))

	for _, h := range signedHeaders {
		if h == "" {
			return nil, errs.ErrInvalidFormat
		}

		if strings.ToLower(h) != h {
			return nil, errs.ErrInvalidFormat
		}

		if _, exists := seen[h]; exists {
			return nil, errs.ErrInvalidFormat
		}

		seen[h] = struct{}{}
	}

	if !sort.StringsAreSorted(signedHeaders) {
		return nil, errs.ErrInvalidFormat
	}

	return signedHeaders, nil
}

func validateContentSHA256(value string) error {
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
