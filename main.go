package main

import (
	_ "MedTest/docs"
	"MedTest/internal/config"
	"MedTest/internal/controllers"
	"MedTest/internal/controllers/middlewares"
	"MedTest/internal/repository"
	"MedTest/internal/service"
	"MedTest/internal/utils"
	"context"
	"fmt"
	"github.com/gorilla/mux"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
	httpSwagger "github.com/swaggo/http-swagger"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	appConfig, err := config.LoadConfig()
	if err != nil {
		fmt.Printf("Failed to load config: %v\n", err)
		os.Exit(1)
	}

	var port int
	port, err = strconv.Atoi(appConfig.DBPort)

	connStr := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable",
		appConfig.DBHost,
		port,
		appConfig.DBUser,
		appConfig.DBPassword,
		appConfig.DBName,
	)

	fmt.Printf("connStr: %s\n", connStr)

	db, err := sqlx.Connect("postgres", connStr)
	if err != nil {
		fmt.Printf("Failed to connect to database: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		fmt.Printf("Failed to ping database: %v\n", err)
		os.Exit(1)
	}

	repo := repository.NewPostgresRepository(db)
	jwtUtil := utils.NewJWTUtil(appConfig)
	bcryptUtil := utils.NewBcryptUtil()
	refreshUtil := utils.NewRefreshUtil(bcryptUtil)
	webhook := service.NewWebhookService(appConfig)
	authService := service.NewAuthService(repo, appConfig, jwtUtil, refreshUtil, webhook, bcryptUtil)

	router := mux.NewRouter()
	middleware := middlewares.NewMiddleware(jwtUtil, repo)
	authHandler := controllers.NewAuthHandler(authService, middleware)
	authHandler.RegisterRoutes(router)
	router.PathPrefix("/swagger/").Handler(httpSwagger.WrapHandler)

	router.HandleFunc("/swagger/swagger.yml", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "swagger/swagger.yml")
	})

	var appPort int
	appPort, err = strconv.Atoi(appConfig.Port)

	server := &http.Server{
		Addr:    fmt.Sprintf(":%d", appPort),
		Handler: router,
	}

	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	go func() {

		fmt.Printf("Server started on :%d\n", appPort)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("Server error: %v\n", err)
		}
	}()

	<-done
	fmt.Println("Server is shutting down...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		fmt.Printf("Server shutdown failed: %v\n", err)
	}
}
