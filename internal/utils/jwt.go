package utils

import (
	"MedTest/internal/config"
	"fmt"
	"github.com/golang-jwt/jwt"
	"github.com/google/uuid"
	"time"
)

type JWTUtil struct {
	secret string
}

func NewJWTUtil(config *config.Config) *JWTUtil {
	return &JWTUtil{secret: config.JWTSecret}
}

func (j *JWTUtil) GenerateAccessToken(userID string) (string, error) {
	claims := jwt.MapClaims{
		"sub": userID,
		"iat": time.Now().Unix(),
		"jti": generateJTI(),
		"exp": time.Now().Add(15 * time.Minute).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS512, claims)
	signedToken, err := token.SignedString([]byte(j.secret))
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}

	return signedToken, nil
}

func (j *JWTUtil) ParseAccessToken(tokenString string) (string, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(j.secret), nil
	})

	if err != nil {
		return "", fmt.Errorf("failed to parse token: %w", err)
	}

	if !token.Valid {
		return "", fmt.Errorf("invalid token")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", fmt.Errorf("invalid claims format")
	}

	userID, ok := claims["sub"].(string)
	if !ok {
		return "", fmt.Errorf("invalid user ID in claims")
	}

	return userID, nil
}

func (j *JWTUtil) ParseJTIAndExpiry(tokenString string) (jti string, exp time.Time, err error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(j.secret), nil
	})

	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to parse token: %w", err)
	}

	if !token.Valid {
		return "", time.Time{}, fmt.Errorf("invalid token")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", time.Time{}, fmt.Errorf("invalid claims format")
	}

	jtiVal, ok := claims["jti"].(string)
	if !ok {
		return "", time.Time{}, fmt.Errorf("jti not found or invalid")
	}

	expFloat, ok := claims["exp"].(float64)
	if !ok {
		return "", time.Time{}, fmt.Errorf("exp not found or invalid")
	}
	exp = time.Unix(int64(expFloat), 0)

	return jtiVal, exp, nil
}

func generateJTI() string {
	return uuid.New().String()
}
