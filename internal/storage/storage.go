package storage

import (
	"github.com/dostqa/s3lite/internal/errs"
	"github.com/dostqa/s3lite/internal/models"
)

func New() *Storage {
	objects := make(map[string]*models.Object)

	return &Storage{
		objects: objects,
	}
}

type Storage struct {
	objects map[string]*models.Object
}

func (s *Storage) GetObject(bucket string, key string) (*models.Object, error) {
	if obj, ok := s.objects[bucket+"/"+key]; ok {
		return obj, nil
	}

	return nil, errs.ErrNotFound
}

func (s *Storage) PutObject(bucket string, key string, obj *models.Object) error {
	s.objects[bucket+"/"+key] = obj

	return nil
}
