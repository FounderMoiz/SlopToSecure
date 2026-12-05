package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("v")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM t WHERE c = '%s'", v))
	_ = fmt.Sprint()
}
