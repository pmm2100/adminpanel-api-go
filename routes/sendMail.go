package routes

import (
	"database/sql"
	"net/http"
	"os"
	"strconv"
	"time"

	"adminPanel.com/db"
	"adminPanel.com/models"
	"adminPanel.com/utils"

	"github.com/gin-gonic/gin"
)

func sendPasswordResetEmail(context *gin.Context) {
	var data map[string]string

	if err := context.ShouldBindJSON(&data); err != nil {
		context.JSON(http.StatusBadRequest, gin.H{"message": "Bad request"})
		return
	}

	email := data["email"]
	token, err := utils.GenerateToken()
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not send password reset email"})
		return
	}
	err = utils.SendPasswordResetEmail(email, token)
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not send password reset email"})
		return
	}
	context.JSON(http.StatusOK, gin.H{"message": "Password reset email send check your mailbox"})
}

func verifyUser(context *gin.Context) {
	type verifyEmail struct {
		Email      string `binding:"required"`
		Code       string `binding:"required"`
		ActionType string `binding:"required"`
	}

	var verifyData verifyEmail
	err := context.ShouldBindJSON(&verifyData)
	if err != nil {
		context.JSON(http.StatusBadRequest, gin.H{"message": "Wrong Params!"})
		return
	}

	tx, err := db.DB.Begin()
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not begin transaction"})
		return
	}
	defer tx.Rollback()

	query := "UPDATE verify SET try=try+1 WHERE email=? AND action_type=? AND try<5"
	_, err = tx.Exec(query, verifyData.Email, "REGISTER")
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not verify user"})
		return
	}

	query = "DELETE FROM verify WHERE email = ? AND action_type = ?	AND try >=5"

	result, err := tx.Exec(query, verifyData.Email, "REGISTER")
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not verify user"})
		return
	}
	if n, _ := result.RowsAffected(); n == 1 {
		if err := tx.Commit(); err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not commit transaction"})
			return
		}
		context.JSON(http.StatusBadRequest, gin.H{"message": "Surpassed tries limit"})
		return
	}

	success, err := utils.VerifyCode(tx, verifyData.Email, verifyData.Code, verifyData.ActionType)

	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not check code"})
		return
	}
	if success {
		user, err := models.GetUserBy("email", verifyData.Email)
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not get data for this user"})
			return
		}
		sid, err := utils.GenerateToken()
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not create session"})
			return
		}
		expiration_date, err := strconv.Atoi(os.Getenv("EXP_DATE"))
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not convert variable from env"})
			return
		}
		expiresAt := time.Now().UTC().Add(time.Duration(expiration_date) * time.Hour)

		_, err = tx.Exec(`
			INSERT OR REPLACE INTO sessions
			(id_hash, user_id, expires_at, ip)
			VALUES (?, ?, ?, ?)`,
			utils.HashToken(sid),
			user.ID,
			expiresAt.Format("2006-01-02 15:04:05"),
			context.ClientIP(),
		)
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{
				"message": "Could not create session",
			})
			return
		}

		token, err := utils.GenerateJWT(user.ID, sid)
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Problem with generating JWT, try again later!"})
			return
		}
		_, err = tx.Exec("UPDATE users SET verified=1 WHERE users.email=?", verifyData.Email)
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not update verified status"})
			return
		}
		if err := tx.Commit(); err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not commit transaction"})
			return
		}
		context.JSON(http.StatusOK, gin.H{"message": "Account verified succesfully!", "token": token})

	} else if !success {
		if err := tx.Commit(); err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not save verification attempt"})
			return
		}
		context.JSON(http.StatusBadRequest, gin.H{"message": "Wrong code or the code is Expired"})
	}

}

func resendVerificationCode(context *gin.Context) {
	type EmailRequest struct {
		Email string `binding:"required"`
	}

	var emailRequest EmailRequest
	err := context.ShouldBindJSON(&emailRequest)

	if err != nil {
		context.JSON(http.StatusBadRequest, gin.H{"message": "Bad request"})
		return
	}

	query := "SELECT 1 FROM users WHERE email=? AND verified = 0"
	var ok int
	err = db.DB.QueryRow(query, emailRequest.Email).Scan(&ok)
	if err == sql.ErrNoRows {
		context.JSON(http.StatusConflict, gin.H{"message": "This account doesn't exists or is already verified"})
		return
	}
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not check verified state"})
		return
	}

	err = utils.SendAuthenitcationEmail(emailRequest.Email)
	if err != nil {
		context.JSON(http.StatusInternalServerError, gin.H{"message": "Could not resend verification email"})
		return
	}
	context.JSON(http.StatusOK, gin.H{"message": "Succesfully resend verification email"})

}
