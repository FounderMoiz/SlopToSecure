package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("v")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM t WHERE c = '%s'", v))
	_ = fmt.Sprint()
}
