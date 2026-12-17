package middleware

import (
	"context"
	"net/http"
	"uuid"
)

const RequestIDKey ContextKey = "request_id"

func ContextWithRequestID(
	ctx context.Context,
	id string,
) context.Context {
	return context.WithValue(ctx, RequestIDKey, id)
}

func RequestIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(RequestIDKey).(string)
	return id, ok
}

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := uuid.NewV4().String()
		ctx := ContextWithRequestID(r.Context(), id)

		w.Header().Set("x-amz-request-id", id)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
