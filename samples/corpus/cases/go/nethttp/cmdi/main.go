package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("v")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+v).Output()
	_ = fmt.Sprint()
}
