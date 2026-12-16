package model

import (
	"errors"
	"time"
)

// User represents a regular user account
type User struct {
	ID            int64      `json:"id"`
	Username      string     `json:"username"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"email_verified"`
	DisplayName   *string    `json:"display_name,omitempty"`
	Avatar        *string    `json:"avatar,omitempty"`
	AvatarType    string     `json:"avatar_type"`
	AvatarURL     *string    `json:"avatar_url,omitempty"`
	Bio           *string    `json:"bio,omitempty"`
	Timezone      string     `json:"timezone,omitempty"`
	Visibility    string     `json:"visibility"`
	OrgVisibility bool       `json:"org_visibility"`
	ShowEmail     bool       `json:"show_email"`
	ShowActivity  bool       `json:"show_activity"`
	ShowOrgs      bool       `json:"show_orgs"`
	Searchable    bool       `json:"searchable"`
	TOTPEnabled   bool       `json:"totp_enabled"`
	CreatedAt     time.Time  `json:"created_at"`
	LastLogin     *time.Time `json:"last_login,omitempty"`
}

// RegisterUserRequest represents a registration request
type RegisterUserRequest struct {
	Username string `json:"username" validate:"required,min=3,max=32"`
	Email    string `json:"email" validate:"required,email,max=255"`
	Password string `json:"password" validate:"required,min=8"`
	// Invite optionally carries a user-registration invite token, permitting
	// account creation when public self-registration is closed (PART 34).
	Invite string `json:"invite,omitempty"`
}

// LoginRequest represents a login request
type LoginRequest struct {
	Identifier string `json:"identifier" validate:"required"` // Username or email
	Password   string `json:"password" validate:"required"`
}

// Error definitions
var (
	ErrUserNotFound          = errors.New("user not found")
	ErrInvalidCredentials    = errors.New("invalid credentials")
	ErrUsernameAlreadyExists = errors.New("username already exists")
	ErrEmailAlreadyExists    = errors.New("email already exists")
	ErrUsernameBlocklisted   = errors.New("username contains blocked word")
	ErrInvalidUsername       = errors.New("invalid username format")
	ErrWeakPassword          = errors.New("password too weak")
)
