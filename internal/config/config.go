package config

import (
	"fmt"
	"github.com/joho/godotenv"
	"os"
)

type Config struct {
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	JWTSecret  string
	WebhookURL string
	Port       string
}

func LoadConfig() (*Config, error) {
	err := godotenv.Load()
	if err != nil {
		return nil, fmt.Errorf("error loading .env file: %w", err)
	}

	config := &Config{
		DBHost:     os.Getenv("DB_HOST"),
		DBPort:     os.Getenv("DB_PORT"),
		DBUser:     os.Getenv("DB_USER"),
		DBPassword: os.Getenv("DB_PASSWORD"),
		DBName:     os.Getenv("DB_NAME"),
		JWTSecret:  os.Getenv("JWT_SECRET"),
		WebhookURL: os.Getenv("WEBHOOK_URL"),
		Port:       os.Getenv("PORT"),
	}

	if config.DBHost == "" || config.DBPort == "" || config.DBUser == "" ||
		config.DBPassword == "" || config.DBName == "" || config.JWTSecret == "" ||
		config.WebhookURL == "" || config.Port == "" {
		return nil, fmt.Errorf("missing environment variables")
	}

	return config, nil
}
