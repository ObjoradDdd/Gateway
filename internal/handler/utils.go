package handler

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"gatewaytest/internal/handler/dto"
	"net/http"

	"github.com/go-playground/validator/v10"
	"github.com/golang-jwt/jwt/v5"
)

func parseToken(tokenString string, publicKey *rsa.PublicKey) (int, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return publicKey, nil
	})

	if err != nil {
		return 0, fmt.Errorf("failed to parse token: %w", err)
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {

		idRaw, ok := claims["id"]
		if !ok {
			return 0, errors.New("id not found in token claims")
		}

		idFloat, ok := idRaw.(float64)
		if !ok {
			return 0, errors.New("id claim is not a number")
		}

		return int(idFloat), nil
	}

	return 0, errors.New("invalid token")
}

func DecodeRequest(w http.ResponseWriter, r *http.Request, req any) error {
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		RespondWithError(w, http.StatusBadRequest, "bad request: invalid json")
		return err
	}
	return nil
}

func RespondWithJSON(w http.ResponseWriter, code int, payload any) {
	buf := new(bytes.Buffer)
	if err := json.NewEncoder(buf).Encode(payload); err != nil {
		RespondWithError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(buf.Bytes())
}

func RespondWithError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(dto.ErrorResponse{Error: message})
}

func DecodeAndValidateRequest(w http.ResponseWriter, r *http.Request, req any, validator *validator.Validate) error {
	if err := DecodeRequest(w, r, req); err != nil {
		RespondWithError(w, http.StatusBadRequest, "error decoding request body")
		return err
	}

	if err := validator.Struct(req); err != nil {
		RespondWithError(w, http.StatusBadRequest, "validation error")
		return err
	}

	return nil
}
