package main

import (
	"fmt"
	"os"

	"adminPanel.com/db"
	"adminPanel.com/routes"
	"adminPanel.com/utils"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func main() {
	godotenv.Load()

	db.InitDB()
	defer db.DB.Close()

	utils.StartMailGarbageCollector()
	utils.StartUnverifiedUsersGarbagerCollector()
	utils.StartSessionsGarbageCollector()

	server := gin.Default()

	server.SetTrustedProxies(nil)

	routes.ChechForRoutes(server)
	err := server.Run(os.Getenv("PORT"))
	if err != nil {
		panic(fmt.Sprintf("Server couldn't start: %v", err))
	}

}
