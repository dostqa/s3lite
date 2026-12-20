package errs

import (
	"errors"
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
