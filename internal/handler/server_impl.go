package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/anxi0uz/messenger/internal/api"
	"github.com/anxi0uz/messenger/internal/config"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type ctxKey string

const (
	requestIDKey ctxKey = "X-Request-ID"
	tokenKey     ctxKey = "Authorization"
	UserKey      ctxKey = "user"

	// response messages
	MsgInternalError = "Internal server error"
	MsgInvalidBody   = "Invalid request body"
	MsgNotFound      = "Not found"
	MsgUnauthorized  = "Unauthorized"
	MsgMissingToken  = "Missing token"
	MsgForbidden     = "Forbidden"

	// response types
	RespError    = "error"
	RespSuccess  = "success"
	RespNotFound = "not found"
)

type Server struct {
	cfg *config.Config
	ctx context.Context
	db  *pgxpool.Pool
	rdb *redis.Client
}

type apiResponse struct {
	RequestID string         `json:"request_id,omitempty"`
	Status    int            `json:"status"`
	Success   bool           `json:"success"`
	Data      map[string]any `json:"data,omitempty"`
}

func NewServer(
	ctx context.Context,
	db *pgxpool.Pool,
	rdb *redis.Client,
	cfg *config.Config,
) *Server {
	return &Server{
		cfg: cfg,
		ctx: ctx,
		db:  db,
		rdb: rdb,
	}
}

// JSON writes a standardised JSON envelope. respType is the key under "data" (e.g. "user", "order").
func (s *Server) JSON(w http.ResponseWriter, r *http.Request, status int, respType string, payload any) {
	rid := middleware.GetReqID(r.Context())
	resp := apiResponse{
		RequestID: rid,
		Status:    status,
		Success:   status >= 200 && status < 300,
	}
	if payload != nil {
		resp.Data = map[string]any{respType: payload}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(resp); err != nil {
		slog.ErrorContext(r.Context(), "json encode failed",
			slog.Int("status", status),
			slog.String("error", err.Error()),
			slog.String("request_id", rid),
		)
	}
}

func (s *Server) Run() error {
	r := chi.NewMux()

	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"https://*", "http://*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type"},
		AllowCredentials: true,
		MaxAge:           300,
	}))
	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	// After running `go generate ./internal/api/...`, mount the generated router:
	api.HandlerFromMux(s, r)

	srv := &http.Server{
		Addr:         s.cfg.Server.Addr(),
		Handler:      r,
		ReadTimeout:  s.cfg.Server.ReadTimeoutDuration(),
		WriteTimeout: s.cfg.Server.WriteTimeoutDuration(),
		IdleTimeout:  s.cfg.Server.IdleTimeoutDuration(),
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server error", slog.String("error", err.Error()))
		}
	}()

	slog.Info("server started", slog.String("addr", s.cfg.Server.Addr()))

	<-s.ctx.Done()

	slog.Info("shutting down server...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	return srv.Shutdown(shutdownCtx)
}

func (s *Server) GetHealth(w http.ResponseWriter, r *http.Request) {
	s.JSON(w, r, http.StatusOK, "health", map[string]string{"status": "ok"})
}

func (s *Server) AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" || r.URL.Path == "/auth/register" || r.URL.Path == "/auth/refresh" || r.URL.Path == "/metrics" || r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}

		tokenStr := r.Header.Get("Authorization")
		if tokenStr == "" {
			s.JSON(w, r, http.StatusUnauthorized, MsgMissingToken, RespError)
			return
		}

		slog.Info("Проверка авторизации")

		claims, err := s.validateAccessToken(r.Context(), tokenStr)
		if err != nil {
			slog.ErrorContext(r.Context(), "Токен не прошел валидацию", slog.String("Token", tokenStr), slog.String("error", err.Error()))
			s.JSON(w, r, http.StatusUnauthorized, MsgUnauthorized, RespError)
			return
		}

		ctx := context.WithValue(r.Context(), UserKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type Claims struct {
	ID      uuid.UUID `json:"id"`
	Email   string    `json:"email"`
	TokenId string    `json:"token_id"`
	jwt.RegisteredClaims
}

func (s *Server) validateAccessToken(ctx context.Context, tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			slog.WarnContext(ctx, "неизвестный алгоритм", "alg", t.Header["alg"])
			return nil, fmt.Errorf("Unexpected signing method: %v", t.Header["alg"])
		}
		return s.cfg.JWT.Secret, nil
	})
	if err != nil {
		return nil, fmt.Errorf("token parse error: %w", err)
	}

	if !token.Valid {
		return nil, errors.New("Invalid token")
	}

	if token.Header["alg"] != "HS256" {
		return nil, errors.New("Only HS256 allowed")
	}

	redisKey := "access_token:" + tokenStr
	if _, err := s.rdb.Get(ctx, redisKey).Result(); err != nil {
		slog.ErrorContext(ctx, "redis error during token validation", "error", err.Error())
		return nil, fmt.Errorf("redis error: %w", err)
	}

	if claims.TokenId == "" {
		return nil, errors.New("missing token id(jti)")
	}

	if claims.ID == uuid.Nil {
		return nil, errors.New("missing user id in claims")
	}

	return claims, nil
}
