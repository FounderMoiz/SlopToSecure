package main

import (
	"fmt"
	"net/http"
	"path/filepath"
)

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
}

func files(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join("files", r.URL.Query().Get("f"))
	http.ServeFile(w, r, p)
}

func main() {
	http.HandleFunc("/hello", hello)
	http.HandleFunc("/files", files)
	http.ListenAndServe(":8080", nil)
}
