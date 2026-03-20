package handler

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"gatewaytest/internal/handler/dto"
	"net/http"
	"strings"
)

type contextKey string

const UserIDKey contextKey = "userID"

func Middleware(publicKey *rsa.PublicKey, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(dto.ErrorResponse{Error: "Authorization header missing"})
			return
		}

		headerParts := strings.Split(authHeader, " ")
		if len(headerParts) != 2 || headerParts[0] != "Bearer" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(dto.ErrorResponse{Error: "Invalid Authorization header format"})
			return
		}

		tokenString := headerParts[1]

		userId, err := parseToken(tokenString, publicKey)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(dto.ErrorResponse{Error: err.Error()})
			return
		}

		ctx := context.WithValue(r.Context(), UserIDKey, userId)

		reqWithContext := r.WithContext(ctx)

		next(w, reqWithContext)
	}
}
