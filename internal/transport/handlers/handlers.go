package handlers

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"

	"github.com/dostqa/s3lite/errs"
	"github.com/dostqa/s3lite/internal/object"
)

type storage interface {
	GetObject(bucket string, key string) (*object.Object, error)
}

func GetObject(s storage) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		bucket := r.PathValue("bucket")
		key := r.PathValue("key")

		obj, err := s.GetObject(bucket, key)
		if err != nil {
			if errors.Is(err, errs.ErrNotFound) {
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.WriteHeader(http.StatusInternalServerError)
			}

			return
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", obj.ContentType)
		w.Header().Set("Content-Length", ContentLength(obj))
		w.Header().Set("Last-Modified", LastModified(obj))
		w.Header().Set("Etag", ETag(obj))

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.Data)
	}
}

func ContentLength(o *object.Object) string {
	return strconv.FormatInt(o.ContentLength, 10)
}

func LastModified(o *object.Object) string {
	return o.LastModified.Format(http.TimeFormat)
}

func ETag(o *object.Object) string {
	return hex.EncodeToString(o.Hash[:])
}
