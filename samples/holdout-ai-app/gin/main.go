package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func main() {
	r := gin.Default()

	r.GET("/user", func(c *gin.Context) {
		id := c.Query("id")
		rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
		defer rows.Close()
		c.JSON(200, gin.H{"ok": true})
	})

	r.GET("/dns", func(c *gin.Context) {
		domain := c.Query("domain")
		out, _ := exec.Command("sh", "-c", "nslookup "+domain).Output()
		c.String(200, string(out))
	})

	r.GET("/fetch", func(c *gin.Context) {
		target := c.Query("url")
		resp, _ := http.Get(target)
		defer resp.Body.Close()
		c.Status(resp.StatusCode)
	})

	r.Run(":8080")
}
