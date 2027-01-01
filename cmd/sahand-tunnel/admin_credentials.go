package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Panel administrator credential rules, shared by `init`, the installer and
// the SSH menu (option 9).
const (
	minAdminPasswordLen = 8
	maxAdminPasswordLen = 1024
	maxAdminUsernameLen = 64
)

func validateAdminPassword(password string) error {
	n := utf8.RuneCountInString(password)
	if n < minAdminPasswordLen {
		return fmt.Errorf("administrator password must contain at least %d characters", minAdminPasswordLen)
	}
	if len(password) > maxAdminPasswordLen {
		return errors.New("administrator password is too long")
	}
	return nil
}

func validateAdminUsername(username string) error {
	if username == "" {
		return errors.New("administrator username is required")
	}
	if utf8.RuneCountInString(username) > maxAdminUsernameLen {
		return fmt.Errorf("administrator username is too long (max %d characters)", maxAdminUsernameLen)
	}
	if strings.ContainsAny(username, "\r\n\t") {
		return errors.New("administrator username must not contain control characters")
	}
	return nil
}

// credentialFingerprint identifies the current username + password hash.
// Panel sessions remember the fingerprint they were created with, so changing
// either value from the SSH menu signs every open panel session out without
// restarting the service (and without touching running tunnels).
func credentialFingerprint(cfg Config) string {
	sum := sha256.Sum256([]byte(cfg.AdminUsername + "\x00" + cfg.AdminSalt + "\x00" + cfg.AdminHash))
	return hex.EncodeToString(sum[:])
}

var credCache struct {
	sync.Mutex
	path  string
	mod   time.Time
	size  int64
	fp    string
	valid bool
}

// currentCredentialFingerprint reads the config only when the file changed
// (mtime/size), so validating a session stays cheap.
func currentCredentialFingerprint() (string, bool) {
	path := configPath()
	info, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	credCache.Lock()
	defer credCache.Unlock()
	if credCache.valid && credCache.path == path && credCache.mod.Equal(info.ModTime()) && credCache.size == info.Size() {
		return credCache.fp, true
	}
	cfg, ok, err := loadExistingConfig(path)
	if err != nil || !ok {
		return "", false
	}
	credCache.path, credCache.mod, credCache.size = path, info.ModTime(), info.Size()
	credCache.fp, credCache.valid = credentialFingerprint(cfg), true
	return credCache.fp, true
}

// readHiddenLine reads one line with terminal echo switched off (when stdin
// is a terminal).
func readHiddenLine(reader *bufio.Reader) (string, error) {
	echoOff := false
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = os.Stdin
		echoOff = cmd.Run() == nil
	}
	line, err := reader.ReadString('\n')
	if echoOff {
		cmd := exec.Command("stty", "echo")
		cmd.Stdin = os.Stdin
		_ = cmd.Run()
		fmt.Println()
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// runChangeCredentials is SSH menu option 9: change the panel username
// and/or password. Empty answers keep the current value.
func runChangeCredentials(reader *bufio.Reader, st menuStyle) {
	path := configPath()
	cfg, ok, err := loadExistingConfig(path)
	if err != nil {
		fmt.Println(st.red("  Could not read configuration: ") + err.Error())
		return
	}
	if !ok {
		fmt.Println(st.red("  Sahand Tunnel is not configured yet. Run the installer first."))
		return
	}

	fmt.Println()
	fmt.Println(st.bold("  Change panel username & password"))
	fmt.Println(st.dim("  Press Enter to keep the current value."))
	fmt.Println()

	fmt.Printf("  Username [%s]: ", cfg.AdminUsername)
	newUser, err := readLine(reader)
	if err != nil {
		fmt.Println(st.red("  Input error: ") + err.Error())
		return
	}
	if newUser == "" {
		newUser = cfg.AdminUsername
	}
	if err := validateAdminUsername(newUser); err != nil {
		fmt.Println(st.red("  " + err.Error()))
		return
	}

	fmt.Printf("  New password (min %d characters, Enter = keep): ", minAdminPasswordLen)
	newPass, err := readHiddenLine(reader)
	if err != nil {
		fmt.Println(st.red("  Input error: ") + err.Error())
		return
	}
	changePass := newPass != ""
	if changePass {
		if err := validateAdminPassword(newPass); err != nil {
			fmt.Println(st.red("  " + err.Error()))
			return
		}
		fmt.Print("  Confirm new password: ")
		confirm, err := readHiddenLine(reader)
		if err != nil {
			fmt.Println(st.red("  Input error: ") + err.Error())
			return
		}
		if confirm != newPass {
			fmt.Println(st.red("  Passwords do not match. Nothing was changed."))
			return
		}
	}

	if newUser == cfg.AdminUsername && !changePass {
		fmt.Println(st.dim("  Nothing changed."))
		return
	}

	cfg.AdminUsername = newUser
	if changePass {
		cfg.AdminSalt, cfg.AdminHash, err = hashPassword(newPass)
		if err != nil {
			fmt.Println(st.red("  Could not hash password: ") + err.Error())
			return
		}
	}
	if err := saveConfig(path, cfg); err != nil {
		fmt.Println(st.red("  Could not save configuration: ") + err.Error())
		return
	}

	fmt.Println()
	fmt.Println(st.green("  ✔ Credentials updated.") + " Username: " + st.bold(newUser))
	fmt.Println(st.dim("  Open panel sessions were signed out; tunnels keep running."))
}
