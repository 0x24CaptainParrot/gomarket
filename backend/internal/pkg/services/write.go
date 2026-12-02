package services

import "errors"

var (
	ErrRefreshTokenExpired = errors.New("refresh token expired")
	ErrRefreshTokenUsed    = errors.New("refresh token already used")
	ErrSessionExpired      = errors.New("session is expired")
)
