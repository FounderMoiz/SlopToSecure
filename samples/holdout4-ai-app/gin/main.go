package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

func main() {
	r := gin.Default()
	r.GET("/products", func(c *gin.Context) {
		var out []map[string]interface{}
		db.Raw("SELECT * FROM products WHERE category = '" + c.Query("cat") + "'").Scan(&out)
		c.JSON(200, out)
	})
	r.GET("/download", func(c *gin.Context) {
		c.File("./files/" + c.Query("name"))
	})
	r.Run()
}
