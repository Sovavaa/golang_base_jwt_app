package utils

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/google/uuid"
)

type RefreshUtil struct {
	bcryptUtil *BcryptUtil
}

func NewRefreshUtil(bcryptUtil *BcryptUtil) *RefreshUtil {
	return &RefreshUtil{bcryptUtil: bcryptUtil}
}

func (r *RefreshUtil) GenerateRefreshToken() (string, string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", fmt.Errorf("failed to generate random token: %w", err)
	}

	refreshToken := base64.StdEncoding.EncodeToString(tokenBytes)

	hash, err := r.bcryptUtil.HashToken(refreshToken)
	if err != nil {
		return "", "", fmt.Errorf("failed to hash refresh token: %w", err)
	}

	return refreshToken, hash, nil
}

func (r *RefreshUtil) ValidateRefreshToken(refreshToken string) (string, error) {
	_, err := base64.StdEncoding.DecodeString(refreshToken)
	if err != nil {
		return "", fmt.Errorf("invalid refresh token format: %w", err)
	}

	return uuid.New().String(), nil
}
