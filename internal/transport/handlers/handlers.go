package handlers

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"

	"github.com/dostqa/s3lite/internal/errs"
	"github.com/dostqa/s3lite/internal/models"
)

type storage interface {
	GetObject(bucket string, key string) (*models.Object, error)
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

func ContentLength(o *models.Object) string {
	return strconv.FormatInt(o.ContentLength, 10)
}

func LastModified(o *models.Object) string {
	return o.LastModified.Format(http.TimeFormat)
}

func ETag(o *models.Object) string {
	return hex.EncodeToString(o.Hash[:])
}

// func GenerateAccessKeyID() (string, error) {
// 	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
// 	const prefix = "S3LT"
// 	const length = 16

// 	result := make([]byte, length)

// 	for i := range result {
// 		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
// 		if err != nil {
// 			return "", err
// 		}

// 		result[i] = alphabet[n.Int64()]
// 	}

// 	return prefix + string(result), nil
// }
