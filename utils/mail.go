package utils

import (
	"database/sql"
	"errors"
	"fmt"
	"net/smtp"
	"os"
	"time"

	"adminPanel.com/db"
	"github.com/joho/godotenv"
)

func SendAuthenitcationEmail(email string) error {

	headerSubject := "Subject: Account veryfication \r\n"
	headerTo := fmt.Sprintf("To: %s\r\n\r\n", email)

	code, err := GenerateEmailAuthenticationCode()
	if err != nil {
		return err
	}

	body := fmt.Sprintf("Your verify code: %v .", code)

	msg := []byte(headerSubject + headerTo + body)

	err = SendMail(string(email), []byte(msg))
	if err != nil {
		return err
	}

	date := time.Now().UTC().Add(15 * time.Minute)
	date_format := date.Format("2006-01-02 15:04:05")

	query := "INSERT OR REPLACE INTO verify (email, code, action_type, date) VALUES (?,?,?,?)"

	_, err = db.DB.Exec(query, email, code, "REGISTER", date_format)
	if err != nil {
		return err
	}
	return nil

}

func SendPasswordResetEmail(email, token string) error {
	headerSubject := "Subject: Password Reset\r\n"
	headerTo := fmt.Sprintf("To: %s\r\n\r\n", email)
	link := token // add link to website here with token
	body := fmt.Sprintf("To reset your password click this link %v", link)

	msg := []byte(headerSubject + headerTo + body)

	query := "SELECT verified FROM users WHERE email=?"
	var verified int
	err := db.DB.QueryRow(query, email).Scan(&verified)
	if err == sql.ErrNoRows {
		return errors.New("Could not reset password, user does not exist")
	}
	if err != nil {
		return err
	}
	if verified == 0 {
		return errors.New("Could not reset password, user is not verified")
	}
	date := time.Now().UTC().Add(15 * time.Minute)
	date_format := date.Format("2006-01-02 15:04:05")
	query = "INSERT OR REPLACE INTO verify (email, code, action_type, date) VALUES (?,?,?,?)"
	token_hash := HashToken(token)
	_, err = db.DB.Exec(query, email, token_hash, "PASSWORDRESET", date_format)
	if err != nil {
		return err
	}

	err = SendMail(string(email), []byte(msg))
	if err != nil {
		return err
	}

	return nil
}

func VerifyPasswordReset(email, token string) (bool, error) {
	var dbtoken string
	query := `
		SELECT code FROM verify
		WHERE email=? AND action_type=? AND code=? AND date >= datetime('now');
	`
	token_hash := HashToken(token)
	err := db.DB.QueryRow(query, email, "PASSWORDRESET", token_hash).Scan(&dbtoken)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func VerifyCode(email, code, actionType string) (bool, error) {
	var dbEmail string

	tx, err := db.DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	query := `
		SELECT email FROM verify
		WHERE email = ? AND code = ? AND action_type = ? AND date >= datetime('now');
	`
	err = tx.QueryRow(query, email, code, actionType).Scan(&dbEmail)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	_, err = tx.Exec("DELETE FROM verify WHERE email = ? AND action_type = ?", email, actionType)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec("UPDATE users SET verified=1 WHERE users.email=?", email)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func SendMail(email string, msg []byte) error {
	godotenv.Load()

	smtp_conn := os.Getenv("SMTP_CONN")
	smtp_from := os.Getenv("SMTP_FROM")
	smtp_pass := os.Getenv("SMTP_PASS")
	smtp_host := os.Getenv("SMTP_HOST")
	smtp_user := os.Getenv("SMTP_USER")
	var emails []string
	emails = append(emails, email)

	auth := smtp.PlainAuth("", smtp_user, smtp_pass, smtp_host)

	err := smtp.SendMail(smtp_host+":"+smtp_conn, auth, smtp_from, emails, msg)
	if err != nil {
		return err
	}
	return nil
}
