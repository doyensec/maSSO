package storage

import (
	"crypto/rsa"
	"encoding/json"

	"golang.org/x/text/language"
)

const (
	ServiceUserID    = "service"
	ServiceUserKeyID = "key1"
)

// knownUserKeys are the JSON keys handled by typed struct fields.
var knownUserKeys = map[string]bool{
	"id": true, "username": true, "password": true,
	"first_name": true, "last_name": true, "email": true,
	"email_verified": true, "phone": true, "phone_verified": true,
	"preferred_language": true, "is_admin": true,
}

type User struct {
	ID                string                 `json:"id"`
	Username          string                 `json:"username"`
	Password          string                 `json:"password"`
	FirstName         string                 `json:"first_name"`
	LastName          string                 `json:"last_name"`
	Email             string                 `json:"email"`
	EmailVerified     bool                   `json:"email_verified"`
	Phone             string                 `json:"phone"`
	PhoneVerified     bool                   `json:"phone_verified"`
	PreferredLanguage language.Tag           `json:"preferred_language"`
	IsAdmin           bool                   `json:"is_admin"`
	Extra             map[string]interface{} `json:"-"`
}

func (u User) MarshalJSON() ([]byte, error) {
	type Alias User
	data, err := json.Marshal(Alias(u))
	if err != nil {
		return nil, err
	}
	if len(u.Extra) == 0 {
		return data, nil
	}
	var base map[string]json.RawMessage
	json.Unmarshal(data, &base)
	for k, v := range u.Extra {
		raw, err := json.Marshal(v)
		if err == nil {
			base[k] = raw
		}
	}
	return json.Marshal(base)
}

func (u *User) UnmarshalJSON(data []byte) error {
	type Alias User
	aux := (*Alias)(u)
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	extra := make(map[string]interface{})
	for k, v := range raw {
		if !knownUserKeys[k] {
			var val interface{}
			json.Unmarshal(v, &val)
			extra[k] = val
		}
	}
	if len(extra) > 0 {
		u.Extra = extra
	}
	return nil
}

type Service struct {
	keys map[string]*rsa.PublicKey
}

type UserStore interface {
	GetUserByID(string) *User
	GetUserByUsername(string) *User
	ExampleClientID() string
	ListUsers() []*User
	AddUser(user *User) error
	UpdateUser(user *User) error
	DeleteUser(id string) error
}
