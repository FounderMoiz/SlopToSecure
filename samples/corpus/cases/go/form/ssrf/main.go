package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v")
	resp, _ := http.Get(v)
	_ = fmt.Sprint()
}
