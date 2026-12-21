package main

import (
	"log"

	"github.com/dostqa/s3lite/internal/object"
	"github.com/dostqa/s3lite/internal/storage"
	"github.com/dostqa/s3lite/internal/transport/handlers"
	"github.com/dostqa/s3lite/internal/transport/middleware"
	"github.com/dostqa/s3lite/internal/transport/server"
	"github.com/dostqa/s3lite/sigv4"
)

func main() {
	str := storage.New()
	str.PutObject("my-bucket", "example.txt", object.New(
		[]byte("some text"),
		"text/plain; charset=utf-8",
	))

	obj, err := str.GetObject("my-bucket", "example.txt")
	if err != nil {
		log.Printf("failed to get object: %s\n", err)
	}

	log.Printf("data: %s\n", string(obj.Data))

	svr := server.New("localhost:8080")
	svr.HandleFuncs(server.HandlerFunc{
		Pattern: "GET /{bucket}/{key...}",
		Handler: handlers.GetObject(str),
	})

	svr.Use(middleware.RequestID)
	svr.Use(middleware.Authenticate(sigv4.NewVerifier(func(_ string) (string, bool) { return "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", true })))

	log.Println("Listening on :8080")

	err = svr.Run()
	if err != nil {
		log.Fatal(err)
	}
}
