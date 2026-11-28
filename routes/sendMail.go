package routes

import (
	"net/http"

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
	token, err := utils.GeneratePasswordResetToken()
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
	context.ShouldBindJSON(&verifyData)

	success, err := utils.VerifyCode(verifyData.Email, verifyData.Code, verifyData.ActionType)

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

		token, err := utils.GenerateJWT(user.ID, user.IsAdmin)
		if err != nil {
			context.JSON(http.StatusInternalServerError, gin.H{"message": "Problem with generating JWT, try again later!"})
			return
		}
		context.JSON(http.StatusOK, gin.H{"message": "Account verified succesfully!", "token": token})

	} else if !success {
		context.JSON(http.StatusBadRequest, gin.H{"message": "Wrong code or the code is Expired"})
	}

}
