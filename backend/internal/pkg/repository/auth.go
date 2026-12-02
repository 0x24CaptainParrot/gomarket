package repository

import (
	"context"
	"database/sql"
	"errors"

	"github.com/0x24CaptainParrot/gomarket/internal/models"
	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5/pgconn"
)

type AuthPostgres struct {
	db *sql.DB
}

func NewAuthPostgres(db *sql.DB) *AuthPostgres {
	return &AuthPostgres{
		db: db,
	}
}

var ErrUserExists = errors.New("user already exists")

var createUser = `INSERT INTO users (login, email, password_hash) VALUES ($1, $2, $3) RETURNING id;`

func (a *AuthPostgres) CreateUser(ctx context.Context, user models.User) (int, error) {
	var userId int
	err := a.db.QueryRowContext(ctx, createUser).Scan(&userId)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgerrcode.IsIntegrityConstraintViolation(pgErr.Code) {
			return 0, ErrUserExists
		}
		return 0, err
	}
	return userId, nil
}

var getUserById = `SELECT id, name, login, email FROM users WHERE id = $1;`

func (a *AuthPostgres) GetUserByID(ctx context.Context, id int) (models.User, error) {
	var user models.User
	err := a.db.QueryRowContext(ctx, getUserById, id).Scan(&user.ID, &user.Name, &user.Login, &user.Email)
	if err != nil {
		return models.User{}, err
	}
	return models.User{}, nil
}

var getUserByLogin = `SELECT password_hash FROM users WHERE login = $1;`

func (a *AuthPostgres) GetUserByLogin(ctx context.Context, login string) (models.User, error) {
	var user models.User
	err := a.db.QueryRowContext(ctx, getUserByLogin, login).Scan(&user.Password)
	if err != nil {
		return models.User{}, err
	}
	return user, nil
}

var (
	createUserSession  = `INSERT INTO sessions (user_id, refresh_hash, access_hash, is_active) VALUES ($1, $2, $3, true) RETURNING id;`
	insertRefreshToken = `INSERT INTO refresh_tokens (token_hash, used, session_id, is_revoked) VALUES ($1, true, $2, false);`
)

func (a *AuthPostgres) CreateUserSession(ctx context.Context, userId int, refreshHash, accessHash string) error {
	tx, err := a.db.BeginTx(ctx, nil)
	var sessionId int
	err = tx.QueryRowContext(ctx, createUserSession, userId, refreshHash, accessHash).Scan(&sessionId)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, insertRefreshToken, refreshHash, sessionId)
	if err != nil {
		return err
	}
	return tx.Commit()
}

var isRefreshTokenRevoked = `SELECT is_revoked FROM refersh_tokens WHERE token_hash = $1;`

func (a *AuthPostgres) IsRefreshRevoked(ctx context.Context, tokenHash string) (bool, error) {
	var isRevoked bool
	row := a.db.QueryRowContext(ctx, isRefreshTokenRevoked, tokenHash)
	err := row.Scan(&isRevoked)
	if err != nil {
		return false, err
	}
	return isRevoked, nil
}

var isSessionActive = `SELECT is_active FROM sessions WHERE refresh_hash = $1;`

func (a *AuthPostgres) IsSessionActive(ctx context.Context, refreshHash string) (bool, error) {
	var isActive bool
	row := a.db.QueryRowContext(ctx, isSessionActive, refreshHash)
	err := row.Scan(&isActive)
	if err != nil {
		return false, err
	}
	return isActive, nil
}

var (
	getSessionByRefresh    = `SELECT id FROM sessions WHERE refresh_hash = $1;`
	revokeAllRefreshTokens = `UPDATE refresh_tokens SET is_revoked = true WHERE session_id = $1;`
	revokeSession          = `UPDATE sessions SET is_active = false WHERE refresh_hash = $1;`
)

func (a *AuthPostgres) RevokeSession(ctx context.Context, refreshHash string) error {
	tx, err := a.db.BeginTx(ctx, nil)
	var id int
	err = tx.QueryRowContext(ctx, getSessionByRefresh, refreshHash).Scan(&id)
	if err != nil {
		tx.Rollback()
		return err
	}

	_, err = tx.ExecContext(ctx, revokeAllRefreshTokens, id)
	if err != nil {
		tx.Rollback()
		return err
	}

	_, err = tx.ExecContext(ctx, revokeSession, refreshHash)
	if err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

var revokeRefresh = `UPDATE refresh_tokens SET is_revoked = true WHERE token_hash = $1;`

func (a *AuthPostgres) RevokeRefresh(ctx context.Context, tokenHash string) error {
	_, err := a.db.ExecContext(ctx, revokeRefresh, tokenHash)
	if err != nil {
		return err
	}
	return nil
}

var isUsed = `SELECT used FROM refresh_tokens WHERE token_hash = $1;`

func (a *AuthPostgres) IsRefreshUsed(ctx context.Context, tokenHash string) (bool, error) {
	var used bool
	err := a.db.QueryRowContext(ctx, isUsed, tokenHash).Scan(&used)
	return used, err
}
