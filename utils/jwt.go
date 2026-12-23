package utils

import (
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/joho/godotenv"
)

func GenerateJWT(ID int64, sid string) (string, error) {
	godotenv.Load()
	var secretKey = os.Getenv("JWT_SECRET")
	if secretKey == "" {
		return "", errors.New("jwt secret is not configured")
	}
	hours, err := strconv.Atoi(os.Getenv("EXP_DATE"))
	if err != nil {
		return "", err
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"ID":  ID,
		"exp": time.Now().Add(time.Duration(hours) * time.Hour).Unix(),
		"sid": sid,
		"aud": "adminPanel.com",
		"iss": "adminPanel.com",
	})
	return token.SignedString([]byte(secretKey))
}

func CheckJWT(token string) (int64, string, error) {
	parsedtoken, err := jwt.Parse(token, func(token *jwt.Token) (interface{}, error) {
		_, ok := token.Method.(*jwt.SigningMethodHMAC)
		if !ok {
			return nil, errors.New("Unknown Signing method!")
		}
		return []byte(os.Getenv("JWT_SECRET")), nil
	},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer("adminPanel.com"),
		jwt.WithAudience("adminPanel.com"),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		return 0, "", errors.New("Could not parse token")
	}
	tokenValid := parsedtoken.Valid
	if !tokenValid {
		return 0, "", errors.New("Token is not valid!")
	}
	claims, ok := parsedtoken.Claims.(jwt.MapClaims)
	if !ok {
		return 0, "", errors.New("Invalid Claims!")
	}

	idF, ok1 := claims["ID"].(float64)
	sid, ok2 := claims["sid"].(string)
	if !ok1 || !ok2 {
		return 0, "", errors.New("One of the values of claims is not a wanted type")
	}
	return int64(idF), sid, nil

}
