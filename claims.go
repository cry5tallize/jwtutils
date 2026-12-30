package jwtutils

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Public errors can be matched using errors.Is.
var (
	ErrInvalidTTL           = errors.New("invalid jwt lifetime")
	ErrNoBlacklist          = errors.New("no blacklist configured")
	ErrEmptySecret          = errors.New("empty jwt secret")
	ErrEmptyToken           = errors.New("empty jwt token")
	ErrInvalidToken         = errors.New("invalid jwt token")
	ErrInvalidSigningMethod = errors.New("invalid jwt signing method")
	ErrInvalidTokenSubject  = errors.New("invalid jwt subject")
	ErrInvalidTokenIssuer   = errors.New("invalid jwt issuer")
	ErrInvalidTokenAudience = errors.New("invalid jwt audience")
	ErrTokenRevoked         = errors.New("jwt token revoked")
)

const TokenSubjectAccess = "access"

// Claims separates application data from the registered JWT fields.
type Claims[T any] struct {
	jwt.RegisteredClaims
	Data T `json:"data"`
}

// IssueTokenRequest uses the issuer defaults for omitted metadata.
type IssueTokenRequest[T any] struct {
	Subject  string
	Audience string
	Issuer   string
	TTL      time.Duration
	Data     T
}

func (c *Claims[T]) ValidateExpected(subject, issuer, audience string) error {
	if c == nil {
		return ErrInvalidToken
	}
	if subject != "" && c.Subject != subject {
		return ErrInvalidTokenSubject
	}
	if issuer != "" && c.Issuer != issuer {
		return ErrInvalidTokenIssuer
	}
	if audience != "" && !c.HasAudience(audience) {
		return ErrInvalidTokenAudience
	}
	return nil
}

func (c *Claims[T]) HasAudience(audience string) bool {
	if c == nil || audience == "" {
		return false
	}
	for _, item := range c.Audience {
		if item == audience {
			return true
		}
	}
	return false
}

// Blacklist implementations must support concurrent use.
type Blacklist interface {
	Revoke(ctx context.Context, tokenID string, expireAt time.Time) error
	IsRevoked(ctx context.Context, tokenID string) (bool, error)
}
