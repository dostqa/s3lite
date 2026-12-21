package middleware

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/dostqa/s3lite/errs"
	"github.com/dostqa/s3lite/sigv4"
)

func Authenticate(v *sigv4.Verifier) func(next http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			alg, _, ok := strings.Cut(r.Header.Get("Authorization"), " ")
			if !ok {
				w.WriteHeader(httpStatus(errs.ErrInvalidFormat))
				return
			}

			switch alg {
			case sigv4.AWS4HMACSHA256:
				if _, err := v.Verify(r); err != nil {
					fmt.Println(err)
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
