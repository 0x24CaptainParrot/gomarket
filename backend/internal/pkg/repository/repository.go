package repository

import (
	"context"
	"database/sql"

	"github.com/0x24CaptainParrot/gomarket/internal/models"
)

type Repository struct {
	AuthorizationRepository AuthorizationRepository
}

type AuthorizationRepository interface {
	CreateUser(ctx context.Context, user models.User) (int, error)
	GetUserByLogin(ctx context.Context, login string) (models.User, error)
	GetUserByID(ctx context.Context, id int) (models.User, error)
	SessionRepository
	RefreshTokenRepository
}

type SessionRepository interface {
	CreateUserSession(ctx context.Context, userId int, refreshHash, accessHash string) error
	IsSessionActive(ctx context.Context, refreshHash string) (bool, error)
	RevokeSession(ctx context.Context, refreshHash string) error
}

type RefreshTokenRepository interface {
	IsRefreshRevoked(ctx context.Context, tokenHash string) (bool, error)
	IsRefreshUsed(ctx context.Context, tokenHash string) (bool, error)
	RevokeRefresh(ctx context.Context, tokenHash string) error
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{
		AuthorizationRepository: NewAuthPostgres(db),
	}
}
