package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/0x24CaptainParrot/gomarket/internal/models"
)

type Repository struct {
	AuthorizationRepository AuthorizationRepository
}

type AuthorizationRepository interface {
	CreateUserWithSession(ctx context.Context, user models.User, expiresAt time.Time, makeRefreshHash func(userID int) ([]byte, error)) error
	GetUserByLogin(ctx context.Context, login string) (models.User, error)
	GetUserByID(ctx context.Context, id int) (models.User, error)
	SessionRepository
	RefreshTokenRepository
}

type SessionRepository interface {
	CreateUserSession(ctx context.Context, userId int, expiresAt time.Time, refreshHash []byte) error
	GetSessionIdByRefreshHash(ctx context.Context, refreshHash []byte) int
	RevokeSession(ctx context.Context, refreshHash []byte) error
}

type RefreshTokenRepository interface {
	RotateRefreshToken(ctx context.Context, oldHash, newHash []byte) error
	SaveRefresh(ctx context.Context, sessionId int, refreshHash []byte) error
	RevokeRefresh(ctx context.Context, tokenHash string) error
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{
		AuthorizationRepository: NewAuthPostgres(db),
	}
}
