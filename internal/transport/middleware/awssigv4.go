package middleware

import (
	"net/http"
	"strings"

	"github.com/dostqa/s3lite/awssigv4"
	"github.com/dostqa/s3lite/errs"
)

type keyProvider interface {
	GetKeyByID(id string) (string, error)
}

func Authenticate(keyProvider keyProvider) func(next http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			alg, _, ok := strings.Cut(r.Header.Get("Authorization"), " ")
			if !ok {
				w.WriteHeader(httpStatus(errs.ErrInvalidFormat))
				return
			}

			switch alg {
			case awssigv4.AWS4HMACSHA256:
				if err := awssigv4.VerifyRequest(r, keyProvider); err != nil {
					w.WriteHeader(httpStatus(err))
					return
				}

			default:
				w.WriteHeader(httpStatus(errs.ErrUnsupported))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
