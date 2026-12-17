package server

import (
	"net/http"

	"github.com/dostqa/s3lite/internal/transport/middleware"
)

func New(addr string) *Server {
	mux := http.NewServeMux()

	return &Server{
		addr:    addr,
		mux:     mux,
		handler: mux,
	}
}

type Server struct {
	addr    string
	mux     *http.ServeMux
	handler http.Handler
}

type HandlerFunc struct {
	Pattern string
	Handler func(http.ResponseWriter, *http.Request)
}

func (s *Server) HandleFuncs(funcs ...HandlerFunc) {
	for _, f := range funcs {
		s.mux.HandleFunc(f.Pattern, f.Handler)
	}
}

func (s *Server) Use(m middleware.Middleware) {
	s.handler = m(s.handler)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) Run() error {
	if err := http.ListenAndServe(s.addr, s); err != nil {
		return err
	}

	return nil
}
