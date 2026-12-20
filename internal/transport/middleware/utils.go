package middleware

import (
	"errors"
	"net/http"

	"github.com/dostqa/s3lite/errs"
)

func httpStatus(err error) int {
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, errs.ErrInvalidFormat):
		return http.StatusBadRequest
	case errors.Is(err, errs.ErrUnsupported):
		return http.StatusNotImplemented
	case errors.Is(err, errs.ErrHashMismatch):
		return http.StatusBadRequest
	case errors.Is(err, errs.ErrSignatureMismatch):
		return http.StatusForbidden
	case errors.Is(err, errs.ErrInvalidSignature):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
