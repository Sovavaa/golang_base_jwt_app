package utils

import (
	"fmt"
	"golang.org/x/crypto/bcrypt"
)

type BcryptUtil struct {
	cost int
}

func NewBcryptUtil() *BcryptUtil {
	return &BcryptUtil{cost: 12}
}

func (b *BcryptUtil) HashToken(token string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(token), b.cost)
	if err != nil {
		return "", fmt.Errorf("failed to hash token: %w", err)
	}
	return string(hash), nil
}

func (b *BcryptUtil) CompareHashAndToken(hash, token string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(token))
}
