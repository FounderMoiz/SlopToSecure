package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("v")
	fmt.Fprintf(w, "<p>%s</p>", v)
	_ = fmt.Sprint()
}
