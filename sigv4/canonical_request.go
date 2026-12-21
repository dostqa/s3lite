package sigv4

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/dostqa/s3lite/errs"
)

// canonicalRequest формирует каноническое представление HTTP-запроса
// в соответствии с требованиями AWS Signature Version 4.
func canonicalRequest(
	method string,
	path string,
	query string,
	headers string,
	signedHeaders string,
	payloadHash string,
) string {
	return strings.Join(
		[]string{
			method,
			path,
			query,
			headers,
			signedHeaders,
			payloadHash,
		}, "\n",
	)
}

func canonicalQuery(r *http.Request) string {
	query := queryPairs(r.URL.Query())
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
				Key:   uriEncode(param, true),
				Value: uriEncode(v, true),
			})
		}
	}

	return res
}

func canonicalHeaders(r *http.Request, signedHeaders []string) (string, error) {
	headers := make([]pair, len(signedHeaders))

	for i, h := range signedHeaders {
		var val string

		if h == "host" {
			val = r.Host
		} else {
			val = normalizeHeaderValues(r.Header[http.CanonicalHeaderKey(h)])

			if val == "" {
				return "", errs.ErrInvalidFormat
			}
		}

		headers[i] = pair{
			Key:   h,
			Value: val,
		}
	}

	var b strings.Builder

	for _, h := range headers {
		b.WriteString(h.Key)
		b.WriteByte(':')
		b.WriteString(h.Value)
		b.WriteByte('\n')

	}

	return b.String(), nil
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
