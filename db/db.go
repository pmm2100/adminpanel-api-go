package db

import (
	"database/sql"
	"fmt"
	"os"

	"github.com/joho/godotenv"
	_ "modernc.org/sqlite"
)

var DB *sql.DB

func InitDB() {
	godotenv.Load()
	var err error
	DB, err = sql.Open("sqlite", os.Getenv("DB_PATH"))
	if err != nil {
		panic(fmt.Errorf("Could not initiate database!\n %v", err))
	}
	DB.SetMaxOpenConns(10)
	DB.SetMaxIdleConns(5)

	createTables()

}

func createTables() {

	createTableUsers := `
		CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL UNIQUE,
			verified INTEGER NOT NULL DEFAULT 0,
			password TEXT NOT NULL,
			date TEXT NOT NULL,
			isadmin INTEGER NOT NULL DEFAULT 0,
			isbanned INTEGER NOT NULL DEFAULT 0,
			lastIP TEXT
		)
	`

	_, err := DB.Exec(createTableUsers)

	if err != nil {
		panic(fmt.Errorf("Could not create users table! \n %v", err))
	}

	createTablePermBanned := `
		CREATE TABLE IF NOT EXISTS permBanned (
			id INTEGER PRIMARY KEY,
			userIP TEXT NOT NULL UNIQUE
		)
	`

	_, err = DB.Exec(createTablePermBanned)

	if err != nil {
		panic(fmt.Errorf("Could not create permBanned table! \n %v", err))
	}

	createTableMailVeryfication := `
		CREATE TABLE IF NOT EXISTS verify (
			email TEXT NOT NULL,
			code TEXT,
			action_type TEXT NOT NULL,
			date TEXT NOT NULL,
			try INT NOT NULL DEFAULT 0,
			PRIMARY KEY (email, action_type)
		)
	`

	_, err = DB.Exec(createTableMailVeryfication)

	if err != nil {
		panic(fmt.Errorf("Could not create verify table! \n %v", err))
	}

}
