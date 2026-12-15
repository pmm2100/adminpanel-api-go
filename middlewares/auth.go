package middlewares

import (
	"database/sql"
	"net/http"

	"adminPanel.com/db"
	"adminPanel.com/models"
	"adminPanel.com/utils"
	"github.com/gin-gonic/gin"
)

func Authenticate(context *gin.Context) {
	permBanned := CheckForBannedIP(context)
	if permBanned {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Your IP have been perm banned"})
		return
	}
	token := context.Request.Header.Get("Authorization")
	if token == "" {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Unauthorized!"})
		return
	}
	id, err := utils.CheckJWT(token)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Unauthorized!"})
		return
	}
	exists, err := CheckIfAccountExists(id)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not check if account exists"})
		return
	}
	if !exists {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Account doesn't exists"})
		return
	}
	err, banned := models.CheckForBanned(id)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not get banned value"})
		return
	}
	if banned == 1 {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "You have been banned!"})
		return
	}
	err = CompareIPs(id, context)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not update IP"})
		return
	}
	context.Set("userId", id)
	context.Next()

}

func AuthenticateAdmin(context *gin.Context) {
	permBanned := CheckForBannedIP(context)
	if permBanned {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Your IP have been perm banned"})
		return
	}
	token := context.Request.Header.Get("Authorization")
	if token == "" {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Unauthorized!"})
		return
	}
	id, err := utils.CheckJWT(token)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Unauthorized!"})
		return
	}
	exists, err := CheckIfAccountExists(id)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not check if account exists"})
		return
	}
	if !exists {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "Account doesn't exists"})
		return
	}
	isAdmin, err := CheckForAdmin(id)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not check for admin"})
		return
	}
	if isAdmin == false {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "You don't have enough priviledges for this action"})
		return
	}
	err, banned := models.CheckForBanned(id)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not get banned value"})
		return
	}
	if banned == 1 {
		context.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "You have been banned!"})
		return
	}
	err = CompareIPs(id, context)
	if err != nil {
		context.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"message": "Could not update IP"})
		return
	}
	context.Set("userId", id)
	context.Next()
}

func CompareIPs(id int64, context *gin.Context) error {
	IP := context.ClientIP()

	var lastIP string
	query := "SELECT lastIP FROM users WHERE id = ?"
	err := db.DB.QueryRow(query, id).Scan(&lastIP)
	if err != nil {
		return err
	}

	if IP != lastIP {
		query := "UPDATE users SET lastIP=? WHERE id = ?"
		_, err = db.DB.Exec(query, lastIP, id)
		if err != nil {
			return err
		}
	}

	return nil
}

func CheckForBannedIP(context *gin.Context) bool {
	IP := context.ClientIP()
	var bannedIP string
	query := "SELECT userIP FROM permBanned WHERE userIP=?"
	err := db.DB.QueryRow(query, IP).Scan(&bannedIP)
	if err == sql.ErrNoRows {
		return false
	} else {
		return true
	}

}

func CheckForAdmin(id int64) (bool, error) {
	var isadmin int64
	query := "SELECT isadmin FROM users WHERE id=?"

	err := db.DB.QueryRow(query, id).Scan(&isadmin)
	if err != nil {
		return false, err
	}
	if isadmin == 1 {
		return true, nil
	} else {
		return false, nil
	}
}

func CheckIfAccountExists(id int64) (bool, error) {
	var exists int
	query := "SELECT 1 FROM users WHERE id=?"
	err := db.DB.QueryRow(query, id).Scan(&exists)

	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil

}
