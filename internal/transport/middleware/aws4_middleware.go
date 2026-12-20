package middleware

import (
	"fmt"
	"net/http"

	"github.com/dostqa/s3lite/internal/errs"
)

type SecretAccessKeyProvider interface {
	GetKeyByID(id string) (string, error)
}

type DefaultSecretAccessKeyProvider struct{}

func (p DefaultSecretAccessKeyProvider) GetKeyByID(_ string) string {
	return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

var (
	keyProvider = DefaultSecretAccessKeyProvider{}
)

func AWSSigV4Verification(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		auth, err := ParseAuthorization(r.Header.Get("Authorization"))
		if err != nil {
			w.WriteHeader(errs.HTTPStatus(err))
			return
		}

		switch a := auth.(type) {
		case *AWSSigV4Auth:
			res, err := CheckSignature(r, a, keyProvider.GetKeyByID(""))
			if err != nil {
				w.WriteHeader(errs.HTTPStatus(err))
				return
			}

			fmt.Println(res)

		default:
			w.WriteHeader(errs.HTTPStatus(errs.ErrUnsupported))
			return
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
