package middleware

import (
	"sort"
	"strings"
	"time"

	"github.com/dostqa/s3lite/internal/errs"
)

// Example
// Authorization:
// AWS4-HMAC-SHA256
// Credential=II5JDQBAN3JYM4DNEB6C/20170710/ru-msk/s3/aws4_request,
// SignedHeaders=host;x-amz-content-sha256;x-amz-date,
// Signature=e912de79c88f07832558244bd867c3d834584c7f8b3d8efe4d0f0ba60b7a1dcb

// AWS4-HMAC-SHA256 Credential=II5JDQBAN3JYM4DNEB6C/20170710/ru-msk/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=e912de79c88f07832558244bd867c3d834584c7f8b3d8efe4d0f0ba60b7a1dcb

type Authorization interface {
	Algorithm() string
}

type AWSSigV4Auth struct {
	alg           string
	Credential    CredentialScope
	SignedHeaders []string
	Signature     string
}

func (a *AWSSigV4Auth) Algorithm() string {
	return a.alg
}

type CredentialScope struct {
	AccessKeyID       string
	Date              string // YYYYMMDD
	Region            string
	Service           string
	RequestTerminator string
}

func (s CredentialScope) String() string {
	return s.AccessKeyID + "/" + s.Date + "/" + s.Region + "/" + s.Service + "/" + s.RequestTerminator
}

const (
	aws4HMACSHA256 = "AWS4-HMAC-SHA256"
)

func ParseAuthorization(header string) (Authorization, error) {
	alg, params, ok := strings.Cut(header, " ")
	if !ok {
		return nil, errs.ErrInvalidFormat
	}

	switch alg {
	case aws4HMACSHA256:
		return ParseAWS4HMACSHA256(params)

	default:
		return nil, errs.ErrUnsupported
	}
}

func ParseAWS4HMACSHA256(rawParams string) (*AWSSigV4Auth, error) {
	params := strings.Split(rawParams, ",")
	rawCredential, rawSignedHeaders, signature, err := parseAuthParams(params)
	if err != nil {
		return nil, err
	}

	credential, err := parseCredentialScope(rawCredential)
	if err != nil {
		return nil, err
	}

	signedHeaders, err := parseSignedHeaders(rawSignedHeaders)
	if err != nil {
		return nil, err
	}

	return &AWSSigV4Auth{
		alg:           aws4HMACSHA256,
		Credential:    credential,
		SignedHeaders: signedHeaders,
		Signature:     signature,
	}, nil
}

func parseAuthParams(params []string) (
	credential string,
	signedHeaders string,
	signature string,
	err error,
) {
	if len(params) != 3 {
		return "", "", "", errs.ErrInvalidFormat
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
			return "", "", "", errs.ErrInvalidFormat
		}

		switch name {
		case credentialParamName:
			if credentialFound {
				return "", "", "", errs.ErrInvalidFormat
			}

			credentialFound = true
			credential = value

		case signedHeadersParamName:
			if signedHeadersFound {
				return "", "", "", errs.ErrInvalidFormat
			}

			signedHeadersFound = true
			signedHeaders = value

		case signatureParamName:
			if signatureFound {
				return "", "", "", errs.ErrInvalidFormat
			}

			signatureFound = true
			signature = value

		default:
			return "", "", "", errs.ErrInvalidFormat
		}
	}

	return
}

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
