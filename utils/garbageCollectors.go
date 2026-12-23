package utils

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"adminPanel.com/db"
)

func StartMailGarbageCollector() {
	go func() {
		ticker := time.NewTicker(10 * time.Minute)

		for range ticker.C {
			expiration_date, err := strconv.Atoi(os.Getenv("SHORT_EXP_DATE"))
			if err != nil {
				fmt.Printf("Could not convert expiration date %v", err)
			}
			result, err := db.DB.Exec(fmt.Sprintf("DELETE FROM verify WHERE date<=datetime('now', '-%v minutes')", expiration_date))
			if err != nil {
				fmt.Printf("Could not delete expired codes, %v", err)
			} else {
				rows, _ := result.RowsAffected()
				if rows > 0 {
					fmt.Printf("Mail garbage collector affected %v rows", rows)
				}
			}
		}
	}()
}

func StartUnverifiedUsersGarbagerCollector() {
	go func() {
		ticker := time.NewTicker(24 * time.Hour)

		for range ticker.C {
			result, err := db.DB.Exec("DELETE FROM users WHERE date<=datetime('now') AND verified=0")
			if err != nil {
				fmt.Printf("Could not delete not verified accounts, %v", err)
			} else {
				rows, _ := result.RowsAffected()
				if rows > 0 {
					fmt.Printf("User garbage collector affected %v rows", rows)
				}
			}
		}
	}()
}

func StartSessionsGarbageCollector() {
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		for range ticker.C {
			_, err := db.DB.Exec("DELETE FROM sessions WHERE expires_at <= datetime('now')")
			if err != nil {
				fmt.Printf("Could not delete old sessions %v", err)
			}
		}
	}()
}
