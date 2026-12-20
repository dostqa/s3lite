package object

import (
	"crypto/md5"
	"time"
)

func New(
	data []byte,
	contentType string,
) *Object {

	return &Object{
		Data:          data,
		ContentType:   contentType,
		ContentLength: int64(len(data)),
		LastModified:  time.Now().UTC(),
		Hash:          md5.Sum(data),
	}
}

type Object struct {
	Data          []byte
	ContentType   string
	ContentLength int64
	LastModified  time.Time
	Hash          [16]byte
}
