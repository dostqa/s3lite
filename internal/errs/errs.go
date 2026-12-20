package errs

import (
	"errors"
	"net/http"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrInvalidFormat     = errors.New("invalid format")
	ErrUnsupported       = errors.New("operation is unsupported")
	ErrHashMismatch      = errors.New("hash mismatch")
	ErrSignatureMismatch = errors.New("signature mismatch")
	ErrInvalidSignature  = errors.New("invalid signature")
	ErrRequestExpired    = errors.New("request expired")
)

func HTTPStatus(err error) int {
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrInvalidFormat):
		return http.StatusBadRequest
	case errors.Is(err, ErrUnsupported):
		return http.StatusNotImplemented
	case errors.Is(err, ErrHashMismatch):
		return http.StatusBadRequest
	case errors.Is(err, ErrSignatureMismatch):
		return http.StatusForbidden
	case errors.Is(err, ErrInvalidSignature):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
