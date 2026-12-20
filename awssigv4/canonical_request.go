package awssigv4

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/dostqa/s3lite/errs"
)

// CanonicalRequestParams содержит параметры HTTP-запроса, необходимые для построения
// Canonical Request в AWS Signature Version 4.
type CanonicalRequestParams struct {
	Host          string
	Method        string
	Path          string
	Query         url.Values
	SignedHeaders []string
	Header        http.Header
	Body          io.ReadCloser
	ContentSHA256 string
}

// CanonicalRequest формирует каноническое представление HTTP-запроса
// (Canonical Request) в соответствии с требованиями AWS Signature Version 4.
//
// Canonical Request состоит из следующих компонентов:
//   - HTTP-метод;
//   - URI;
//   - строка параметров запроса;
//   - заголовки;
//   - список подписанных заголовков;
//   - хэш тела запроса.
func CanonicalRequest(params CanonicalRequestParams) (string, error) {
	var builder strings.Builder

	builder.WriteString(params.Method)
	builder.WriteByte('\n')

	builder.WriteString(URIEncodeKeepSlash(params.Path))
	builder.WriteByte('\n')

	builder.WriteString(canonicalQueryString(params.Query))
	builder.WriteByte('\n')

	canonHeaders, err := canonicalHeaders(params.Host, params.Header, params.SignedHeaders)
	if err != nil {
		return "", err
	}
	builder.WriteString(canonHeaders)
	builder.WriteByte('\n')

	builder.WriteString(signedHeaders(params.SignedHeaders))
	builder.WriteByte('\n')

	hash, err := verifyPayloadHash(params.Body, params.ContentSHA256)
	if err != nil {
		return "", err
	}
	builder.WriteString(hash)

	return builder.String(), nil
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

func queryPairs(urlValues url.Values) []pair {
	res := make([]pair, 0)

	for param, values := range urlValues {
		for _, v := range values {
			res = append(res, pair{
				Key:   URIEncodeEscapeSlash(param),
				Value: URIEncodeEscapeSlash(v),
			})
		}
	}

	return res
}

func canonicalHeaders(hostVal string, header http.Header, signedHeaders []string) (string, error) {
	var host = "host"

	n := len(signedHeaders)
	headers := make([]pair, n)

	for i, h := range signedHeaders {
		var values []string

		if h == host {
			values = []string{hostVal}
		} else {
			values = header.Values(h)
		}

		if len(values) == 0 {
			return "", errs.ErrInvalidFormat
		}

		val := normalizeHeaderValues(values)

		headers[i] = pair{
			Key:   h,
			Value: val,
		}
	}

	var res strings.Builder

	for _, h := range headers {
		res.WriteString(h.Key)
		res.WriteByte(':')
		res.WriteString(h.Value)
		res.WriteByte('\n')

	}

	return res.String(), nil
}

// normalizeHeaderValues нормализует значения HTTP-заголовка.
//
// Удаляет лишние пробельные символы в каждом значении, заменяет
// последовательности пробелов одним пробелом и объединяет значения
// через запятую.
func normalizeHeaderValues(values []string) string {
	normalized := make([]string, len(values))

	for i, v := range values {
		normalized[i] = strings.Join(strings.Fields(v), " ")
	}

	return strings.Join(normalized, ",")
}

func sortPairs(pairs []pair) {
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].Key != pairs[j].Key {
			return pairs[i].Key < pairs[j].Key
		}

		return pairs[i].Value < pairs[j].Value
	})
}

type pair struct {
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

func verifyPayloadHash(body io.ReadCloser, contentSHA256 string) (string, error) {
	if contentSHA256 == UnsignedPayload {
		return UnsignedPayload, nil
	}

	payload, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}

	body = io.NopCloser(bytes.NewReader(payload))

	hash := sha256.Sum256(payload)
	computed := hex.EncodeToString(hash[:])

	if contentSHA256 != computed {
		return "", errs.ErrHashMismatch
	}

	return computed, nil
}
