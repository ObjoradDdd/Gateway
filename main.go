package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	client "gatewaytest/internal/client"
	handler "gatewaytest/internal/handler"
	auth "gatewaytest/internal/handler/auth"
	pb "gatewaytest/internal/proto"

	"github.com/joho/godotenv"
)

func main() {

	// Канал для получения ошибок от серверов
	serverErrors := make(chan error, 1)

	// Создание основного контекста, который будет отменён при получении сигнала завершения
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Загружаем переменные окружения из .env файла
	if err := godotenv.Load(); err != nil {
		slog.Error("no .env file found, using system environment variables")
		return
	}

	// Инициализируем gRPC клиент
	authClient, conn, err := client.NewAuthClient(os.Getenv("AUTH_SERVICE_ADDR"))
	if err != nil {
		slog.Error("Failed to create auth client", slog.Any("error", err))
		return
	}
	defer conn.Close()

	// Загружаем публичный ключ для верификации JWT токенов
	publicKey, err := loadPublicKey(os.Getenv("PUBLIC_KEY_PATH"))
	if err != nil {
		slog.Error("Failed to load public key")
		return
	}

	// Настраиваем HTTP маршруты и запускаем сервер
	router := setupRouter(authClient, publicKey)

	// Создаем wait group для управления горутинами
	wg := &sync.WaitGroup{}

	// Запускаем HTTP сервер
	var srv *http.Server
	port, err := strconv.Atoi(os.Getenv("SERVER_PORT"))
	if err != nil {
		slog.Error("invalid SERVER_PORT", "error", err)
		return
	} else {
		srv = &http.Server{
			Addr:    fmt.Sprintf(":%d", port),
			Handler: router,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slog.Info("server is starting", "port", port, "url", fmt.Sprintf("http://localhost:%d", port))
			serverErrors <- srv.ListenAndServe()
		}()
	}

	select {
	case err := <-serverErrors:
		slog.Error("Server error", slog.Any("error", err))
	case <-ctx.Done():
		slog.Info("Shutting down server...")
	}

	// Создаем контекст с таймаутом для корректного завершения сервера
	if srv != nil {
		shutdownCtx, serverStop := context.WithTimeout(context.Background(), 10*time.Second)
		defer serverStop()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("forced shutdown", "error", err)
			srv.Close()
		}
	}

	wg.Wait()
	slog.Info("Server stopped")
}

func loadPublicKey(path string) (*rsa.PublicKey, error) {
	keyData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		slog.Error("Failed to parse PEM block containing the public key")
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		slog.Error("Failed to parse public key")
		return nil, err
	}

	publicKey, ok := pub.(*rsa.PublicKey)
	if !ok {
		log.Fatal("Key type is not RSA")
	}

	return publicKey, nil
}

func setupRouter(authClient pb.AuthServiceClient, publicKey *rsa.PublicKey) *http.ServeMux {
	authHandler := auth.NewAuthHandler(authClient)

	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/auth/register", authHandler.HandleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", authHandler.HandleLogin)

	mux.HandleFunc("DELETE /api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		handler.Middleware(publicKey, authHandler.HandleDeleteUser)(w, r)
	})
	mux.HandleFunc("POST /api/v1/user/change-password", func(w http.ResponseWriter, r *http.Request) {
		handler.Middleware(publicKey, authHandler.HandleChangePassword)(w, r)
	})
	mux.HandleFunc("POST /api/v1/user/change-login", func(w http.ResponseWriter, r *http.Request) {
		handler.Middleware(publicKey, authHandler.HandleChangeLogin)(w, r)
	})

	return mux
}
