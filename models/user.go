package models

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"adminPanel.com/db"
	"adminPanel.com/utils"
	"github.com/gin-gonic/gin"
)

type UserLogin struct {
	ID       int64
	Username string `binding:"required"`
	Email    string `binding:"required"`
	Password string `binding:"required"`
	verified int
	date     string
	IsAdmin  int
	IsBanned int
}

type User struct {
	ID              int64
	Username        string `binding:"required"`
	Email           string
	Password        string `binding:"required"`
	Passreset_token string `json:"token"`
	verified        int
	date            string
	IsAdmin         int
	IsBanned        int
	IP              string
}

type Data struct {
	SearchVal string `binding:"required"`
	Value     any    `binding:"required"`
}

func (u *UserLogin) RegisterUser(context *gin.Context) error {
	query := "INSERT INTO users (username, email, password, date) VALUES (?,?,?,?)"
	stmt, err := db.DB.Prepare(query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	hash, err := utils.HashPassword(u.Password)
	if err != nil {
		return err
	}

	result, err := stmt.Exec(u.Username, u.Email, hash, time.Now())
	if err != nil {
		return err
	}

	id, err := result.LastInsertId()
	if err != nil {
		return err
	}
	u.ID = id
	u.IsAdmin = 0
	u.IsBanned = 0

	query = "INSERT INTO sessions (id_hash, user_id, expires_at, ip) VALUES (?,?,?,?)"

	sid, err := utils.GenerateToken()
	if err != nil {
		return err
	}

	exp_time, err := strconv.Atoi(os.Getenv("EXP_DATE"))
	if err != nil {
		return err
	}

	date := time.Now().UTC().Add(time.Duration(exp_time) * time.Hour)
	date_format := date.Format("2006-01-02 15:04:05")

	_, err = db.DB.Exec(query, utils.HashToken(sid), u.ID, date_format, context.ClientIP())
	if err != nil {
		return err
	}
	return nil

}

func CheckLogIn(username, password, IP string) (string, error) {
	query := "SELECT id, password FROM users WHERE username=?"
	var hash string
	var id int
	row := db.DB.QueryRow(query, username)
	err := row.Scan(&id, &hash)
	if err != nil {
		return "", errors.New("Invalid Credentials")
	}
	err, banned := CheckForBanned(int64(id))
	if err != nil {
		return "", errors.New("Could not get banned data")
	}
	if banned == 1 {
		return "", errors.New("You have been banned")
	} else if banned != 1 && banned != 0 {
		return "", errors.New("Unexpected banned value")
	}

	query = "SELECT verified FROM users WHERE users.id = ?"
	var verified int
	err = db.DB.QueryRow(query, id).Scan(&verified)

	if err == sql.ErrNoRows {
		return "", errors.New("Could not find verified value")
	}
	if verified == 0 {
		return "", errors.New("User is not verified")
	}

	ok := utils.ComparePasswordToHash(hash, password)
	if !ok {
		return "", errors.New("Invalid Password")
	}

	exp_time, err := strconv.Atoi(os.Getenv("EXP_DATE"))
	if err != nil {
		return "", err
	}
	date := time.Now().UTC().Add(time.Duration(exp_time) * time.Hour)
	date_format := date.Format("2006-01-02 15:04:05")

	query = "INSERT OR REPLACE INTO sessions (id_hash, user_id, expires_at, ip) VALUES (?,?,?,?)"

	sid, err := utils.GenerateToken()
	if err != nil {
		return "", err
	}

	_, err = db.DB.Exec(query, utils.HashToken(sid), id, date_format, IP)
	if err != nil {
		return "", err
	}
	return sid, nil

}

func GetUserBy(searchVal string, value any) (*User, error) {
	var u User

	allowed := map[string]bool{
		"id":       true,
		"username": true,
		"email":    true,
		"verified": true,
		"date":     true,
		"ip":       true,
	}

	if !allowed[searchVal] {
		return nil, errors.New("invalid search field")
	}

	query := fmt.Sprintf(
		`SELECT id, username, email, verified, date, isadmin, isbanned, sessions.ip FROM users 
		INNER JOIN sessions ON sessions.user_id=users.id
		WHERE %v = ?`,
		searchVal,
	)
	row := db.DB.QueryRow(query, value)
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.verified, &u.date, &u.IsAdmin, &u.IsBanned, &u.IP)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func GetUsersBy(searchVal string, value any) ([]*User, error) {
	var userArr []*User

	allowed := map[string]bool{
		"id":       true,
		"username": true,
		"email":    true,
		"verified": true,
		"date":     true,
		"ip":       true,
	}

	if !allowed[searchVal] {
		return nil, errors.New("invalid search field")
	}

	query := fmt.Sprintf(
		`SELECT id, username, email, verified, date, isadmin, isbanned, sessions.ip FROM users 
		INNER JOIN sessions ON sessions.user_id=users.id
		WHERE %v LIKE ?`,
		searchVal,
	)
	rows, err := db.DB.Query(query, fmt.Sprintf("%%%v%%", value))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var u User
		err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.verified, &u.date, &u.IsAdmin, &u.IsBanned, &u.IP)
		if err != nil {
			return nil, err
		}
		userArr = append(userArr, &u)
	}
	return userArr, rows.Err()
}

func (UpdatedUser *User) UpdateUserPassword(email, token string) error {
	isValid, err := utils.VerifyPasswordReset(email, token)
	if err != nil {
		return err
	}
	if !isValid {
		return errors.New("Code is invalid")
	}
	query := "UPDATE users SET username=?, password=? WHERE email = ?"
	hash, err := utils.HashPassword(UpdatedUser.Password)
	if err != nil {
		return err
	}
	_, err = db.DB.Exec(query, UpdatedUser.Username, hash, email)
	if err != nil {
		return err
	}
	userData, err := GetUserBy("email", email)
	if err != nil {
		return err
	}
	query = "DELETE FROM verify WHERE email=? AND action_type=?"
	_, err = db.DB.Exec(query, userData.Email, "PASSWORDRESET")
	if err != nil {
		return err
	}
	return nil
}

func DeleteUser(id int64) error {
	_, err := GetUserBy("id", id)
	if err != nil {
		return errors.New("User with this id doesn't exists")
	}
	query := "DELETE FROM users WHERE users.id=?"
	_, err = db.DB.Exec(query, id)
	if err != nil {
		return err
	}
	return nil

}

func AdminDeleteUser(id int64) error {
	_, err := GetUserBy("id", id)
	if err != nil {
		return errors.New("User with this id doesn't exists")
	}
	query := "DELETE FROM users WHERE id=?"
	_, err = db.DB.Exec(query, id)
	if err != nil {
		return err
	}
	return nil
}

func (UpdatedUser *UserLogin) AdminUpdateUserData(id int64) error {
	query := "UPDATE users SET username=?, password=?, email=? WHERE id = ?"
	hash, err := utils.HashPassword(UpdatedUser.Password)
	if err != nil {
		return err
	}
	_, err = db.DB.Exec(query, UpdatedUser.Username, hash, UpdatedUser.Email, id)
	if err != nil {
		return err
	}
	return nil
}

func Logout(id int) error {
	query := "DELETE FROM sessions WHERE sessions.user_id = ?"
	_, err := db.DB.Exec(query, id)
	if err != nil {
		return err
	}
	return nil
}
