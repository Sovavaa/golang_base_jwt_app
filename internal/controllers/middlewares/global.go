package middlewares

import (
	"MedTest/internal/repository"
	"MedTest/internal/utils"
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type Middleware struct {
	jwtUtil *utils.JWTUtil
	repo    *repository.PostgresRepository
}

func NewMiddleware(jwtUtil *utils.JWTUtil, repo *repository.PostgresRepository) *Middleware {
	return &Middleware{
		jwtUtil: jwtUtil,
		repo:    repo,
	}
}

func (m *Middleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			respondWithError(w, http.StatusUnauthorized, "Authorization header missing")
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			respondWithError(w, http.StatusUnauthorized, "Invalid authorization header format")
			return
		}

		userID, err := m.jwtUtil.ParseAccessToken(parts[1])
		if err != nil {
			respondWithError(w, http.StatusUnauthorized, err.Error())
			return
		}

		jti, _, err := m.jwtUtil.ParseJTIAndExpiry(parts[1])
		if err != nil {
			http.Error(w, "Failed to extract JTI", http.StatusUnauthorized)
			return
		}
		revoked, err := m.repo.IsTokenRevoked(jti)
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		if revoked {
			http.Error(w, "Token has been revoked", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), "userID", userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func respondWithError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}
