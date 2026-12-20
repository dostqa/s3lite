package middleware

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/dostqa/s3lite/internal/errs"
)

var (
	aws4              = "AWS4"
	xAmzContentSha256 = "x-amz-content-sha256"
	xAmzDate          = "x-amz-date"
	unsignedPayload   = "UNSIGNED-PAYLOAD"
)

func CheckSignature(
	r *http.Request,
	auth *AWSSigV4Auth,
	secretKey string,
) (bool, error) {
	canonicalRequest, err := canonicalRequestFrom(r, auth)
	if err != nil {
		return false, err
	}

	stringToSign, err := StringToSign(r, canonicalRequest, auth.Credential)
	if err != nil {
		return false, err
	}

	computed, err := Sign(stringToSign, secretKey, auth.Credential)
	if err != nil {
		return false, err
	}

	signature, err := hex.DecodeString(auth.Signature)
	if err != nil {
		return false, errs.ErrInvalidSignature
	}

	if len(signature) != sha256.Size {
		return false, errs.ErrInvalidSignature
	}

	if !hmac.Equal(signature, computed) {
		return false, errs.ErrSignatureMismatch
	}

	return true, nil
}

func Sign(
	stringToSign string,
	secretKey string,
	creds CredentialScope,
) ([]byte, error) {
	dateKey, err := hmacsha256([]byte(aws4+secretKey), creds.Date)
	if err != nil {
		return nil, err
	}

	dateRegionKey, err := hmacsha256(dateKey, creds.Region)
	if err != nil {
		return nil, err
	}

	dateRegionServiceKey, err := hmacsha256(dateRegionKey, creds.Service)
	if err != nil {
		return nil, err
	}

	signingKey, err := hmacsha256(dateRegionServiceKey, creds.RequestTerminator)
	if err != nil {
		return nil, err
	}

	signature, err := hmacsha256(signingKey, stringToSign)
	if err != nil {
		return nil, err
	}

	return []byte(signature), nil
}

func hmacsha256(key []byte, msgs ...string) ([]byte, error) {
	mac := hmac.New(sha256.New, []byte(key))

	for _, m := range msgs {
		if _, err := mac.Write([]byte(m)); err != nil {
			return nil, err
		}
	}

	return mac.Sum(nil), nil
}

func StringToSign(
	r *http.Request,
	canonReq string,
	creds CredentialScope,
) (string, error) {
	var builder strings.Builder

	builder.WriteString(aws4HMACSHA256)
	builder.WriteByte('\n')

	if err := validateRequestDate(r, creds); err != nil {
		return "", err
	}

	builder.WriteString(r.Header.Get(xAmzDate))
	builder.WriteByte('\n')

	builder.WriteString(creds.String())
	builder.WriteByte('\n')

	hash := sha256.Sum256([]byte(canonReq))
	builder.WriteString(hex.EncodeToString(hash[:]))

	return builder.String(), nil
}

func validateRequestDate(r *http.Request, creds CredentialScope) error {
	const awsDateFormat = "20060102T150405Z"

	rawDate := r.Header.Get(xAmzDate)

	requestDate, err := time.Parse(awsDateFormat, rawDate)
	if err != nil {
		return errs.ErrInvalidFormat
	}

	if requestDate.Format("20060102") != creds.Date {
		return errs.ErrInvalidFormat
	}

	const maxClockSkew = 15 * time.Minute

	if delta := time.Since(requestDate); delta > maxClockSkew ||
		delta < -maxClockSkew {
		return errs.ErrRequestExpired
	}

	return nil
}

func canonicalRequestFrom(
	r *http.Request,
	auth *AWSSigV4Auth,
) (string, error) {
	var canonReqBuilder strings.Builder

	canonReqBuilder.WriteString(r.Method)
	canonReqBuilder.WriteByte('\n')

	canonReqBuilder.WriteString(awsURIEncodeKeepSlash(r.URL.Path))
	canonReqBuilder.WriteByte('\n')

	canonReqBuilder.WriteString(canonicalQueryString(r.URL.Query()))
	canonReqBuilder.WriteByte('\n')

	headers := auth.SignedHeaders
	canonHeaders, err := canonicalHeaders(r, headers)
	if err != nil {
		return "", err
	}
	canonReqBuilder.WriteString(canonHeaders)
	canonReqBuilder.WriteByte('\n')

	canonReqBuilder.WriteString(signedHeaders(headers))
	canonReqBuilder.WriteByte('\n')

	hash, err := hashedPayload(r)
	if err != nil {
		return "", err
	}
	canonReqBuilder.WriteString(hash)

	return canonReqBuilder.String(), nil
}

func canonicalQueryString(urlValues url.Values) string {
	query := queryPairs(urlValues)
	sortPairs(query)

	var res strings.Builder

	for i, q := range query {
		if i > 0 {
			res.WriteByte('&')
		}

		res.WriteString(q.Key)
		res.WriteByte('=')
		res.WriteString(q.Value)
	}

	return res.String()
}

func queryPairs(urlValues url.Values) []Pair {
	res := make([]Pair, 0)

	for param, values := range urlValues {
		for _, v := range values {
			res = append(res, Pair{
				Key:   awsURIEncodeEscapeSlash(param),
				Value: awsURIEncodeEscapeSlash(v),
			})
		}
	}

	return res
}

var host = "host"

func canonicalHeaders(r *http.Request, signedHeaders []string) (string, error) {
	n := len(signedHeaders)
	headers := make([]Pair, n)

	for i, h := range signedHeaders {
		var values []string

		if h == host {
			values = []string{r.Host}
		} else {
			values = r.Header.Values(h)
		}

		if len(values) == 0 {
			return "", errs.ErrInvalidFormat
		}

		val := normalizeHeaderValue(values)

		headers[i] = Pair{
			Key:   h,
			Value: val,
		}
	}

	var res strings.Builder

	for i, h := range headers {
		res.WriteString(h.Key)
		res.WriteByte(':')
		res.WriteString(h.Value)
		if i != n-1 {
			res.WriteByte('\n')
		}
	}

	return res.String(), nil
}

func normalizeHeaderValue(values []string) string {
	normalized := make([]string, len(values))

	for i, v := range values {
		normalized[i] = strings.Join(strings.Fields(v), " ")
	}

	return strings.Join(normalized, ",")
}

func sortPairs(pairs []Pair) {
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].Key != pairs[j].Key {
			return pairs[i].Key < pairs[j].Key
		}

		return pairs[i].Value < pairs[j].Value
	})
}

type Pair struct {
	Key   string
	Value string
}

func signedHeaders(headers []string) string {
	n := len(headers) - 1

	var res strings.Builder

	for i, h := range headers {
		res.WriteString(h)

		if i != n {
			res.WriteByte(';')
		}
	}

	return res.String()
}

// TODO:
// Предусмотреть ситуацию с большим телом запроса

func hashedPayload(r *http.Request) (string, error) {
	expected := r.Header.Get(xAmzContentSha256)

	if expected == unsignedPayload {
		return unsignedPayload, nil
	}

	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return "", err
	}

	r.Body = io.NopCloser(bytes.NewReader(payload))

	hash := sha256.Sum256(payload)
	computed := hex.EncodeToString(hash[:])

	if expected != computed {
		return "", errs.ErrHashMismatch
	}

	return computed, nil
}
