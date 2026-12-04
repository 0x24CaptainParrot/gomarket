package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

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

var (
	ErrUserExists          = errors.New("user already exists, login or email already exists")
	ErrInvalidRefreshToken = errors.New("invalid refresh token")
	ErrRefreshTokenReuse   = errors.New("refresh token already used")
)

var (
	createUser    = `INSERT INTO users (login, email, password_hash) VALUES ($1, $2, $3) RETURNING id;`
	createSession = `
		WITH new_session AS (
			INSERT INTO sessions (user_id, expires_at) 
			VALUES (1$, $2) RETURNING id
		)
		INSERT INTO refresh_tokens (session_id, refresh_hash) 
		SELECT id, $3 FROM new_session;
		`
)

func (a *AuthPostgres) CreateUserWithSession(
	ctx context.Context,
	user models.User,
	expiresAt time.Time,
	makeRefreshHash func(userID int) ([]byte, error),
) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin registration: %w", err)
	}
	defer tx.Rollback()

	var userID int
	err = tx.QueryRowContext(ctx, createUser, user.Login, user.Email, user.Password).Scan(&userID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgerrcode.UniqueViolation {
			switch pgErr.ConstraintName {
			case "users_login_lower_uq", "users_email_lower_uq":
				return ErrUserExists
			}
		}
		return fmt.Errorf("insert user: %w", err)
	}

	refreshHash, err := makeRefreshHash(userID)
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, createSession, userID, expiresAt, refreshHash); err != nil {
		return fmt.Errorf("insert first session: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit registration: %w", err)
	}

	return nil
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

var getUserByLogin = `SELECT id, password_hash FROM users WHERE lower(login) = lower($1);`

func (a *AuthPostgres) GetUserByLogin(ctx context.Context, login string) (models.User, error) {
	var user models.User
	err := a.db.QueryRowContext(ctx, getUserByLogin, login).Scan(&user.ID, &user.Password)
	return user, err
}

func (a *AuthPostgres) CreateUserSession(ctx context.Context, userID int, expiresAt time.Time, refreshHash []byte) error {
	_, err := a.db.ExecContext(ctx, createSession, userID, expiresAt, refreshHash)
	return err
}

var (
	query1 = `SELECT s.id FROM refresh_tokens AS rt
				JOIN sessions AS s ON s.id = rt.session_id
				WHERE rt.token_hash = $1 
				FOR UPDATE OF s;`
	query2 = `SELECT rt.id, s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), 
					rt.used_at IS NOT NULL 
			FROM refresh_tokens AS rt 
			JOIN sessions AS s ON s.id = rt.session_id 
			WHERE rt.session_id = $1 AND rt.token_hash = $2;`
	query3             = `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1;`
	updateRefreshToken = `UPDATE refresh_tokens SET used_at = clock_timestamp WHERE id = $1;`
	setNewRefreshToken = `INSERT INTO refresh_tokens (session_id, token_hash) VALUES ($1, $2);`
)

func (a *AuthPostgres) RotateRefreshToken(ctx context.Context, oldHash, newHash []byte) error {
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelReadCommitted,
	})
	if err != nil {
		return fmt.Errorf("begin refresh rotation: %w", err)
	}
	defer tx.Rollback()

	var sessionId int64
	err = tx.QueryRowContext(ctx, query1, oldHash).Scan(&sessionId)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidRefreshToken
	}
	if err != nil {
		return fmt.Errorf("lock refresh session: %w", err)
	}

	var tokenID int64
	var active, used bool
	err = tx.QueryRowContext(ctx, query2, sessionId, oldHash).Scan(&tokenID, &active, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidRefreshToken
	}

	if err != nil {
		return fmt.Errorf("read refresh state: %w", err)
	}

	if !active {
		return ErrInvalidRefreshToken
	}

	if used {
		_, err = tx.ExecContext(ctx, query3, sessionId)
		if err != nil {
			return fmt.Errorf("revoke session after refresh reuse: %w", err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit session revocation: %w", err)
		}
		return ErrInvalidRefreshToken
	}

	_, err = tx.ExecContext(ctx, updateRefreshToken, tokenID)
	if err != nil {
		return fmt.Errorf("mark refersh token used: %w", err)
	}

	_, err = tx.ExecContext(ctx, setNewRefreshToken, sessionId, newHash)
	if err != nil {
		return fmt.Errorf("insert replacement refresh token: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit refresh rotation: %w", err)
	}

	return nil
}

var getSessionId = `SELECT session_id FROM sessions WHERE refresh_hash = $1;`

func (a *AuthPostgres) GetSessionIdByRefreshHash(ctx context.Context, refreshHash []byte) int {
	var sessionId int
	err := a.db.QueryRowContext(ctx, getSessionId, refreshHash).Scan(&sessionId)
	if err != nil {
		return -1
	}
	return sessionId
}

var saveRefresh = `INSERT INTO refresh_tokens (session_id, refresh_hash, used_at) VALUES ($1, $2, $3, now());`

func (a *AuthPostgres) SaveRefresh(ctx context.Context, sessionId int, refreshHash []byte) error {
	_, err := a.db.ExecContext(ctx, saveRefresh)
	if err != nil {
		return err
	}
	return nil
}

var (
	getSessionByRefresh    = `SELECT id FROM sessions WHERE refresh_hash = $1;`
	revokeAllRefreshTokens = `UPDATE refresh_tokens SET is_revoked = true WHERE session_id = $1;`
	revokeSession          = `UPDATE sessions SET is_active = false WHERE refresh_hash = $1;`
)

func (a *AuthPostgres) RevokeSession(ctx context.Context, refreshHash []byte) error {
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
