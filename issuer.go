// Package jwtutils issues and verifies HS256 tokens with optional revocation.
package jwtutils

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

// Issuer is safe to share when its clock and blacklist are concurrency-safe.
type Issuer[T any] struct {
	config
}

type config struct {
	generate                  JTIGenerator
	secret                    []byte
	ttl                       time.Duration
	issuer, audience, subject string
	now                       func() time.Time
	list                      Blacklist
}

// Option configures an Issuer at construction.
type Option func(*config)

// WithTTL replaces the two-hour default.
func WithTTL(d time.Duration) Option { return func(i *config) { i.ttl = d } }

// WithIssuer sets and requires iss.
func WithIssuer(s string) Option { return func(i *config) { i.issuer = s } }

// WithAudience sets and requires aud.
func WithAudience(s string) Option { return func(i *config) { i.audience = s } }

// WithSubject sets and requires sub.
func WithSubject(s string) Option { return func(i *config) { i.subject = s } }

// WithBlacklist enables revocation. The caller owns the store.
func WithBlacklist(b Blacklist) Option { return func(i *config) { i.list = b } }

// WithNowFunc supplies a clock for both issuance and verification.
func WithNowFunc(f func() time.Time) Option {
	return func(i *config) {
		if f != nil {
			i.now = f
		}
	}
}

// JTIGenerator returns a unique ID per token. It must be safe for concurrent calls.
type JTIGenerator func() (string, error)

// WithJTIGenerator replaces the default random 128-bit ID generator.
func WithJTIGenerator(fn JTIGenerator) Option {
	return func(i *config) { i.generate = fn }
}

func randomJTI() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

// NewIssuer constructs an HS256 issuer. Use a random secret of at least 32 bytes.
func NewIssuer[T any](secret string, opts ...Option) (*Issuer[T], error) {
	if secret == "" {
		return nil, ErrEmptySecret
	}
	i := &config{generate: randomJTI, secret: []byte(secret), ttl: 2 * time.Hour, now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(i)
		}
	}
	if i.ttl < time.Second {
		return nil, ErrInvalidTTL
	}
	if i.generate == nil {
		return nil, ErrMissingTokenID
	}
	return &Issuer[T]{config: *i}, nil
}

func (i *Issuer[T]) registered(m IssueTokenRequest[T]) (jwt.RegisteredClaims, error) {
	if m.TTL == 0 {
		m.TTL = i.ttl
	}
	if m.TTL < time.Second {
		return jwt.RegisteredClaims{}, ErrInvalidTTL
	}
	if m.Subject == "" {
		m.Subject = i.subject
	}
	if m.Issuer == "" {
		m.Issuer = i.issuer
	}
	if m.Audience == "" {
		m.Audience = i.audience
	}
	now := i.now()
	c := Claims[T]{RegisteredClaims: jwt.RegisteredClaims{
		Subject:   m.Subject,
		Issuer:    m.Issuer,
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(m.TTL)),
	}}
	if m.Audience != "" {
		c.Audience = jwt.ClaimStrings{m.Audience}
	}
	if err := c.ValidateExpected(i.subject, i.issuer, i.audience); err != nil {
		return jwt.RegisteredClaims{}, err
	}
	id, err := i.generate()
	if err != nil {
		return jwt.RegisteredClaims{}, fmt.Errorf("generate jti: %w", err)
	}
	if strings.TrimSpace(id) == "" || !utf8.ValidString(id) {
		return jwt.RegisteredClaims{}, ErrMissingTokenID
	}
	c.ID = id
	return c.RegisteredClaims, nil
}

// Issue signs the request data with a fresh token ID.
func (i *Issuer[T]) Issue(req IssueTokenRequest[T]) (string, *Claims[T], error) {
	r, err := i.registered(req)
	if err != nil {
		return "", nil, err
	}
	c := &Claims[T]{RegisteredClaims: r, Data: req.Data}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(i.secret)
	if err != nil {
		return "", nil, err
	}
	return s, c, nil
}

type payload = Claims[json.RawMessage]

func (i *Issuer[T]) verify(s string) (*payload, error) {
	if s == "" {
		return nil, ErrEmptyToken
	}
	c := new(payload)
	_, err := jwt.ParseWithClaims(s, c, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, ErrInvalidSigningMethod
		}
		return i.secret, nil
	}, jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(i.now))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if strings.TrimSpace(c.ID) == "" {
		return nil, ErrMissingTokenID
	}
	if err := c.ValidateExpected(i.subject, i.issuer, i.audience); err != nil {
		return nil, err
	}
	return c, nil
}

func (i *Issuer[T]) active(ctx context.Context, s string) (*payload, error) {
	c, err := i.verify(s)
	if err != nil || i.list == nil {
		return c, err
	}
	revoked, err := i.list.IsRevoked(ctx, c.ID)
	if err != nil {
		return nil, fmt.Errorf("check revocation: %w", err)
	}
	if revoked {
		return nil, ErrTokenRevoked
	}
	return c, nil
}

// Validate checks the signature, time, configured policy and revocation.
func (i *Issuer[T]) Validate(ctx context.Context, s string) (*Claims[T], error) {
	c, err := i.active(ctx, s)
	if err != nil {
		return nil, err
	}
	out := &Claims[T]{RegisteredClaims: c.RegisteredClaims}
	if err := json.Unmarshal(c.Data, &out.Data); err != nil {
		return nil, fmt.Errorf("%w: data: %w", ErrInvalidToken, err)
	}
	return out, nil
}

// ParseAndValidate uses Validate with a background context.
func (i *Issuer[T]) ParseAndValidate(s string) (*Claims[T], error) {
	return i.Validate(context.Background(), s)
}

// Revoke verifies the token and records its ID until expiration.
func (i *Issuer[T]) Revoke(ctx context.Context, s string) error {
	if i.list == nil {
		return ErrNoBlacklist
	}
	c, err := i.verify(s)
	if err != nil {
		return err
	}
	return i.list.Revoke(ctx, c.ID, c.ExpiresAt.Time)
}
