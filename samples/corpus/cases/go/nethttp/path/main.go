package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("v")
	f, _ := os.Open("/srv/files/" + v)
	_ = fmt.Sprint()
}
