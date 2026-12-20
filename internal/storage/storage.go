package storage

import (
	"github.com/dostqa/s3lite/errs"
	"github.com/dostqa/s3lite/internal/object"
)

func New() *Storage {
	objects := make(map[string]*object.Object)

	return &Storage{
		objects: objects,
	}
}

type Storage struct {
	objects map[string]*object.Object
}

func (s *Storage) GetObject(bucket string, key string) (*object.Object, error) {
	if obj, ok := s.objects[bucket+"/"+key]; ok {
		return obj, nil
	}

	return nil, errs.ErrNotFound
}

func (s *Storage) PutObject(bucket string, key string, obj *object.Object) error {
	s.objects[bucket+"/"+key] = obj

	return nil
}
