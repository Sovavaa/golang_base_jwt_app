package controllers

import (
	"MedTest/internal/controllers/middlewares"
	"MedTest/internal/models"
	"MedTest/internal/service"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
)

type AuthHandler struct {
	authService *service.AuthService
	middleware  *middlewares.Middleware
}

func NewAuthHandler(authService *service.AuthService, middleware *middlewares.Middleware) *AuthHandler {
	return &AuthHandler{authService: authService, middleware: middleware}
}

func (h *AuthHandler) RegisterRoutes(router *mux.Router) {
	router.HandleFunc("/auth/register", h.Register).Methods("POST")
	router.HandleFunc("/auth/login", h.Login).Methods("POST")
	router.HandleFunc("/auth/refresh", h.Refresh).Methods("POST")
	router.Handle("/auth/user", h.middleware.Middleware(http.HandlerFunc(h.GetUser))).Methods("GET")
	router.Handle("/auth/logout", h.middleware.Middleware(http.HandlerFunc(h.Logout))).Methods("POST")
}

// Register godoc
// @Summary Регистрация пользователя
// @Description Создает нового пользователя с указанным email и паролем
// @Tags auth
// @Accept json
// @Produce json
// @Param input body models.RegisterRequest true "Email and Password"
// @Success 200 {object} models.User
// @Failure 400 {object} models.ErrorResponse
// @Failure 409 {object} models.ErrorResponse
// @Failure 500 {object} models.ErrorResponse
// @Router /auth/register [post]
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var input models.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}

	if input.Email == "" || input.Password == "" {
		respondWithError(w, http.StatusBadRequest, "Email and password are required")
		return
	}

	user, err := h.authService.GetUserByEmail(input.Email)
	if user != nil {
		respondWithError(w, http.StatusConflict, "User already exists")
		return
	}

	newUser, err := h.authService.Register(input.Email, input.Password)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Registration failed: %v", err))
		return
	}

	respondWithJSON(w, http.StatusOK, newUser)
}

// Login godoc
// @Summary Авторизация пользователя
// @Description Получение access и refresh токенов для пользователя по GUID
// @Tags auth
// @Accept json
// @Produce json
// @Param input body models.UserID true "User ID"
// @Success 200 {object} models.TokenPair
// @Failure 400 {object} models.ErrorResponse
// @Failure 500 {object} models.ErrorResponse
// @Router /auth/login [post]
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var input models.UserID
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}

	if input.ID == "" {
		respondWithError(w, http.StatusBadRequest, "User ID is required")
		return
	}

	userAgent := r.UserAgent()
	ipAddress := "192.131.134"

	tokens, err := h.authService.Login(input.ID, userAgent, ipAddress)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Login failed: %v", err))
		return
	}

	respondWithJSON(w, http.StatusOK, tokens)
}

// Refresh godoc
// @Summary Обновление токенов
// @Description Получение новой пары токенов по старому refresh токену
// @Tags auth
// @Accept json
// @Produce json
// @Param input body models.TokenPair true "Token pair"
// @Success 200 {object} models.TokenPair
// @Failure 400 {object} models.ErrorResponse
// @Failure 401 {object} models.ErrorResponse
// @Failure 500 {object} models.ErrorResponse
// @Router /auth/refresh [post]
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var input models.TokenPair
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}

	if input.AccessToken == "" || input.RefreshToken == "" {
		respondWithError(w, http.StatusBadRequest, "Access and refresh tokens are required")
		return
	}

	userAgent := r.UserAgent()
	ipAddress := getIPAddress(r)

	tokens, err := h.authService.Refresh(input.AccessToken, input.RefreshToken, userAgent, ipAddress)
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "mismatch") {
			status = http.StatusUnauthorized
		}
		respondWithError(w, status, fmt.Sprintf("Refresh failed: %v", err))
		return
	}

	respondWithJSON(w, http.StatusOK, tokens)
}

// GetUser godoc
// @Summary Получение текущего пользователя
// @Description Возвращает GUID текущего аутентифицированного пользователя
// @Tags auth
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {object} models.User
// @Failure 401 {object} models.ErrorResponse
// @Failure 500 {object} models.ErrorResponse
// @Router /auth/user [get]
func (h *AuthHandler) GetUser(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value("userID").(string)
	if !ok {
		respondWithError(w, http.StatusUnauthorized, "User ID not found in context")
		return
	}

	user, err := h.authService.GetUser(userID)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to get user: %v", err))
		return
	}

	respondWithJSON(w, http.StatusOK, user)
}

// Logout godoc
// @Summary Выход из системы
// @Description Удаляет все refresh токены пользователя
// @Tags auth
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {object} map[string]string
// @Failure 401 {object} models.ErrorResponse
// @Failure 500 {object} models.ErrorResponse
// @Router /auth/logout [post]
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value("userID").(string)
	if !ok {
		respondWithError(w, http.StatusUnauthorized, "User ID not found in context")
		return
	}

	authHeader := r.Header.Get("Authorization")
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || parts[0] != "Bearer" {
		respondWithError(w, http.StatusBadRequest, "Invalid Authorization header")
		return
	}
	accessToken := parts[1]

	if err := h.authService.Logout(userID, accessToken); err != nil {
		respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Logout failed: %v", err))
		return
	}

	respondWithJSON(w, http.StatusOK, map[string]string{"message": "Successfully logged out"})
}

func respondWithJSON(w http.ResponseWriter, code int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(payload)
}

func respondWithError(w http.ResponseWriter, code int, message string) {
	respondWithJSON(w, code, models.ErrorResponse{Error: message})
}

func getIPAddress(r *http.Request) string {
	ip := r.Header.Get("X-Forwarded-For")
	if ip == "" {
		ip = r.RemoteAddr
	}
	return ip
}
