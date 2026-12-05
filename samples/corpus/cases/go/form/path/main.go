package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v")
	f, _ := os.Open("/srv/files/" + v)
	_ = fmt.Sprint()
}
