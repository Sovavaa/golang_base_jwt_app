package repository

import (
	"MedTest/internal/models"
	"MedTest/internal/utils"
	"fmt"
	"github.com/jmoiron/sqlx"
	"time"
)

type PostgresRepository struct {
	db *sqlx.DB
}

func NewPostgresRepository(db *sqlx.DB) *PostgresRepository {
	return &PostgresRepository{db: db}
}

func (r *PostgresRepository) SaveUser(user *models.User) error {
	query := `
		INSERT INTO users (id, email, password, created_at, updated_at)
		VALUES (:id, :email, :password, :created_at, :updated_at)
	`
	_, err := r.db.NamedExec(query, user)
	if err != nil {
		return fmt.Errorf("failed to save user: %w", err)
	}
	return nil
}

func (r *PostgresRepository) SaveRefreshToken(token *models.RefreshToken) error {
	query := `
		INSERT INTO refresh_tokens (id, user_id, refresh_token_hash, user_agent, ip_address, issued_at, expires_at)
		VALUES (:id, :user_id, :refresh_token_hash, :user_agent, :ip_address, :issued_at, :expires_at)
	`
	_, err := r.db.NamedExec(query, token)
	if err != nil {
		return fmt.Errorf("failed to save refresh token: %w", err)
	}
	return nil
}

func (r *PostgresRepository) GetRefreshTokenByUserIDAndHash(userID, refreshToken string, bcryptUtil *utils.BcryptUtil) (*models.RefreshToken, error) {
	var token models.RefreshToken
	query := `SELECT * FROM refresh_tokens WHERE user_id = $1 AND expires_at > $2 ORDER BY issued_at DESC LIMIT 1`
	err := r.db.Get(&token, query, userID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}

	if err := bcryptUtil.CompareHashAndToken(token.RefreshTokenHash, refreshToken); err != nil {
		return nil, fmt.Errorf("invalid refresh token hash: %w", err)
	}

	return &token, nil
}

func (r *PostgresRepository) DeleteRefreshTokenByUserID(userID string) error {
	query := `DELETE FROM refresh_tokens WHERE user_id = $1`
	_, err := r.db.Exec(query, userID)
	if err != nil {
		return fmt.Errorf("failed to delete refresh token: %w", err)
	}
	return nil
}

func (r *PostgresRepository) GetUserByID(id string) (*models.User, error) {
	var user models.User
	query := `SELECT id, email, created_at, updated_at FROM users WHERE id = $1`
	err := r.db.Get(&user, query, id)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	return &user, nil
}

func (r *PostgresRepository) GetUserByEmail(email string) (*models.User, error) {
	var user models.User
	query := `SELECT id, email, created_at, updated_at FROM users WHERE email = $1`
	err := r.db.Get(&user, query, email)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	return &user, nil
}

func (r *PostgresRepository) SaveRevokedToken(t *models.RevokedToken) error {
	query := `INSERT INTO revoked_tokens (jti, expires_at) VALUES ($1, $2)`
	_, err := r.db.Exec(query, t.JTI, t.ExpiresAt)
	if err != nil {
		return fmt.Errorf("failed to save revoked token: %w", err)
	}
	return nil
}

func (r *PostgresRepository) IsTokenRevoked(jti string) (bool, error) {
	var exists bool
	query := `SELECT EXISTS(SELECT 1 FROM revoked_tokens WHERE jti = $1)`
	err := r.db.QueryRow(query, jti).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check if token is revoked: %w", err)
	}
	return exists, nil
}
