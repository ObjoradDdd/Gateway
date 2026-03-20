package auth

import (
	"net/http"

	"github.com/go-playground/validator/v10"

	handler "gatewaytest/internal/handler"
	pb "gatewaytest/internal/proto"
)

type AuthHandler struct {
	authClient pb.AuthServiceClient
	validator  *validator.Validate
}

func NewAuthHandler(authClient pb.AuthServiceClient) *AuthHandler {
	return &AuthHandler{
		authClient: authClient,
		validator:  validator.New(),
	}
}

type RegisterRequest struct {
	Login    string `json:"login" validate:"required,min=3"`
	Password string `json:"password" validate:"required,min=6"`
}

type LoginRequest struct {
	Login    string `json:"login" validate:"required"`
	Password string `json:"password" validate:"required"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,min=6"`
}

type ChangeLoginRequest struct {
	NewLogin string `json:"new_login" validate:"required,min=3"`
}

type AuthResponse struct {
	UserId int    `json:"user_id"`
	Token  string `json:"token"`
}

type SuccessResponse struct {
	Message string `json:"message"`
}

func (h *AuthHandler) HandleRegister(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req RegisterRequest
	if err := handler.DecodeAndValidateRequest(w, r, &req, h.validator); err != nil {
		return
	}

	resp, err := h.authClient.Register(r.Context(), &pb.RegisterRequest{
		Login:    req.Login,
		Password: req.Password,
	})

	if err != nil {
		handler.RespondWithError(w, http.StatusInternalServerError, "Registration failed: "+err.Error())
		return
	}

	handler.RespondWithJSON(w, http.StatusCreated, AuthResponse{
		UserId: int(resp.UserId),
		Token:  resp.Token,
	})
}

func (h *AuthHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req LoginRequest
	if err := handler.DecodeAndValidateRequest(w, r, &req, h.validator); err != nil {
		return
	}

	resp, err := h.authClient.Login(r.Context(), &pb.LoginRequest{
		Login:    req.Login,
		Password: req.Password,
	})

	if err != nil {
		handler.RespondWithError(w, http.StatusUnauthorized, "Login failed: "+err.Error())
		return
	}

	handler.RespondWithJSON(w, http.StatusOK, AuthResponse{
		UserId: int(resp.UserId),
		Token:  resp.Token,
	})
}

func (h *AuthHandler) HandleDeleteUser(w http.ResponseWriter, r *http.Request) {

	_, err := h.authClient.DeleteUser(r.Context(), &pb.DeleteUserRequest{})

	if err != nil {
		handler.RespondWithError(w, http.StatusInternalServerError, "Failed to delete user: "+err.Error())
		return
	}

	handler.RespondWithJSON(w, http.StatusOK, SuccessResponse{Message: "User deleted successfully"})
}

func (h *AuthHandler) HandleChangePassword(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req ChangePasswordRequest
	if err := handler.DecodeAndValidateRequest(w, r, &req, h.validator); err != nil {
		return
	}

	_, err := h.authClient.ChangeUserPassword(r.Context(), &pb.ChangeUserPasswordRequest{
		CurrentPassword: req.CurrentPassword,
		NewPassword:     req.NewPassword,
	})

	if err != nil {
		handler.RespondWithError(w, http.StatusInternalServerError, "Failed to change password: "+err.Error())
		return
	}

	handler.RespondWithJSON(w, http.StatusOK, SuccessResponse{Message: "Password changed successfully"})
}

func (h *AuthHandler) HandleChangeLogin(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req ChangeLoginRequest
	if err := handler.DecodeAndValidateRequest(w, r, &req, h.validator); err != nil {
		return
	}

	_, err := h.authClient.ChangeUserLogin(r.Context(), &pb.ChangeUserLoginRequest{
		NewLogin: req.NewLogin,
	})

	if err != nil {
		handler.RespondWithError(w, http.StatusInternalServerError, "Failed to change login: "+err.Error())
		return
	}

	handler.RespondWithJSON(w, http.StatusOK, SuccessResponse{Message: "Login changed successfully"})
}
