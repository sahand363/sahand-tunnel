package main

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminPasswordMinimumIsEight(t *testing.T) {
	if err := validateAdminPassword("1234567"); err == nil {
		t.Fatal("7-character password accepted")
	}
	if err := validateAdminPassword("12345678"); err != nil {
		t.Fatalf("8-character password rejected: %v", err)
	}
	if err := validateAdminPassword(strings.Repeat("a", maxAdminPasswordLen+1)); err == nil {
		t.Fatal("over-long password accepted")
	}
}

func TestAdminUsernameValidation(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("u", maxAdminUsernameLen+1), "a\nb"} {
		if validateAdminUsername(bad) == nil {
			t.Fatalf("username %q accepted", bad)
		}
	}
	if err := validateAdminUsername("admin"); err != nil {
		t.Fatal(err)
	}
}

// Changing the username or password signs open panel sessions out.
func TestCredentialChangeInvalidatesSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("SAHAND_CONFIG", path)

	salt, hash, err := hashPassword("oldpassword")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Role: "master", AdminUsername: "admin", AdminSalt: salt, AdminHash: hash}
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}

	token, err := createSession()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", "sahand_session="+token)
	if !validSession(req) {
		t.Fatal("fresh session is not valid")
	}

	time.Sleep(20 * time.Millisecond) // make sure mtime moves on coarse filesystems
	cfg.AdminSalt, cfg.AdminHash, _ = hashPassword("newpass8")
	cfg.AdminUsername = "boss"
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	if validSession(req) {
		t.Fatal("session survived a credential change")
	}
}
