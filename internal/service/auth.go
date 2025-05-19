package service

import (
	"MedTest/internal/config"
	"MedTest/internal/models"
	"MedTest/internal/repository"
	"MedTest/internal/utils"
	"fmt"
	"github.com/google/uuid"
	"time"
)

type AuthService struct {
	repo        *repository.PostgresRepository
	config      *config.Config
	jwtUtil     *utils.JWTUtil
	refreshUtil *utils.RefreshUtil
	webhook     *WebhookService
	bcryptUtil  *utils.BcryptUtil
}

func NewAuthService(repo *repository.PostgresRepository, config *config.Config, jwtUtil *utils.JWTUtil, refreshUtil *utils.RefreshUtil, webhook *WebhookService, bcryptUtil *utils.BcryptUtil) *AuthService {
	return &AuthService{
		repo:        repo,
		config:      config,
		jwtUtil:     jwtUtil,
		refreshUtil: refreshUtil,
		webhook:     webhook,
		bcryptUtil:  bcryptUtil,
	}
}

func (s *AuthService) Register(email, password string) (*models.User, error) {
	if email == "" || password == "" {
		return nil, fmt.Errorf("email and password are required")
	}

	hashedPassword, err := s.bcryptUtil.HashToken(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	userID := uuid.New().String()
	now := time.Now()
	user := &models.User{
		ID:        userID,
		Email:     email,
		Password:  hashedPassword,
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err := s.repo.SaveUser(user); err != nil {
		return nil, fmt.Errorf("failed to save user: %w", err)
	}

	return user, nil
}

func (s *AuthService) Login(userID, userAgent, ipAddress string) (*models.TokenPair, error) {
	_, err := s.repo.GetUserByID(userID)
	if err != nil {
		return nil, fmt.Errorf("user not found: %w", err)
	}

	accessToken, err := s.jwtUtil.GenerateAccessToken(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	refreshToken, refreshTokenHash, err := s.refreshUtil.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	tokenID := uuid.New().String()
	expiresAt := time.Now().Add(7 * 24 * time.Hour)
	refreshTokenData := &models.RefreshToken{
		ID:               tokenID,
		UserID:           userID,
		RefreshTokenHash: refreshTokenHash,
		UserAgent:        userAgent,
		IPAddress:        ipAddress,
		IssuedAt:         time.Now(),
		ExpiresAt:        expiresAt,
	}

	if err := s.repo.DeleteRefreshTokenByUserID(userID); err != nil {
		return nil, fmt.Errorf("failed to delete old refresh token: %w", err)
	}

	if err := s.repo.SaveRefreshToken(refreshTokenData); err != nil {
		return nil, fmt.Errorf("failed to save refresh token: %w", err)
	}

	return &models.TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}

func (s *AuthService) Refresh(accessToken, refreshToken, userAgent, ipAddress string) (*models.TokenPair, error) {
	userID, err := s.jwtUtil.ParseAccessToken(accessToken)
	if err != nil {
		return nil, fmt.Errorf("invalid access token: %w", err)
	}

	storedToken, err := s.repo.GetRefreshTokenByUserIDAndHash(userID, refreshToken, s.bcryptUtil)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	if storedToken.UserAgent != userAgent {
		if err := s.repo.DeleteRefreshTokenByUserID(userID); err != nil {
			return nil, fmt.Errorf("failed to deauthorize user: %w", err)
		}
		return nil, fmt.Errorf("user-agent mismatch")
	}

	if storedToken.IPAddress != ipAddress {
		payload := &models.WebhookPayload{
			UserID:    userID,
			OldIP:     storedToken.IPAddress,
			NewIP:     ipAddress,
			Timestamp: time.Now(),
		}
		if err := s.webhook.SendWebhook(payload); err != nil {
			fmt.Printf("failed to send webhook: %v\n", err)
		}
	}

	newAccessToken, err := s.jwtUtil.GenerateAccessToken(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate new access token: %w", err)
	}

	newRefreshToken, newRefreshTokenHash, err := s.refreshUtil.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate new refresh token: %w", err)
	}

	newTokenID := uuid.New().String()
	newRefreshTokenData := &models.RefreshToken{
		ID:               newTokenID,
		UserID:           userID,
		RefreshTokenHash: newRefreshTokenHash,
		UserAgent:        userAgent,
		IPAddress:        ipAddress,
		IssuedAt:         time.Now(),
		ExpiresAt:        time.Now().Add(7 * 24 * time.Hour),
	}

	if err := s.repo.DeleteRefreshTokenByUserID(userID); err != nil {
		return nil, fmt.Errorf("failed to delete old refresh token: %w", err)
	}

	if err := s.repo.SaveRefreshToken(newRefreshTokenData); err != nil {
		return nil, fmt.Errorf("failed to save new refresh token: %w", err)
	}

	return &models.TokenPair{
		AccessToken:  newAccessToken,
		RefreshToken: newRefreshToken,
	}, nil
}

func (s *AuthService) GetUser(userID string) (*models.User, error) {
	user, err := s.repo.GetUserByID(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	return user, nil
}

func (s *AuthService) GetUserByEmail(email string) (*models.User, error) {
	user, err := s.repo.GetUserByEmail(email)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	return user, nil
}

func (s *AuthService) Logout(userID, accessToken string) error {
	jti, exp, err := s.jwtUtil.ParseJTIAndExpiry(accessToken)
	if err != nil {
		return fmt.Errorf("invalid access token: %w", err)
	}

	if err := s.repo.SaveRevokedToken(&models.RevokedToken{
		JTI:       jti,
		ExpiresAt: time.Unix(exp.Unix(), 0),
	}); err != nil {
		return fmt.Errorf("failed to revoke access token: %w", err)
	}

	if err := s.repo.DeleteRefreshTokenByUserID(userID); err != nil {
		return fmt.Errorf("failed to logout: %w", err)
	}

	return nil
}
