package main

// Panel "Update" button.
//
// GET  /api/v1/update          -> current version, the newest build on GitHub
//                                 and whether it is newer (cached 15 min;
//                                 ?refresh=1 forces a new check)
// POST /api/v1/update          -> starts /usr/local/bin/sahand-tunnel-update
//                                 in its own transient systemd unit, so the
//                                 installer can restart this service without
//                                 killing itself. The panel then waits for
//                                 /api/v1/health to report the new version.
//
// Channels (same rule as install.sh):
//   stable  the newest non-prerelease GitHub release (tag vX.Y.Z) that has
//           the Linux binaries and SHA256SUMS, if its version is at least
//           minStableVersion (older 0.x releases are ignored);
//   dev     the rolling "dev" pre-release built from every push to main.
// A release build (vX.Y.Z) follows stable; a dev build (dev-<commit>) follows
// dev. A release build with no usable stable release on GitHub follows dev.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	updateRepo        = "sahand363/sahand-tunnel"
	updateScript      = "/usr/local/bin/sahand-tunnel-update"
	minStableVersion  = "0.5.0"
	updateCheckTTL    = 15 * time.Minute
	updateHTTPTimeout = 10 * time.Second
)

// updateAPIBase is the GitHub API root (tests point it at a local server).
var updateAPIBase = "https://api.github.com"

type updateStatus struct {
	Current         string `json:"current"`
	Channel         string `json:"channel"`
	Latest          string `json:"latest"`
	UpdateAvailable bool   `json:"update_available"`
	CheckedAt       string `json:"checked_at,omitempty"`
	Error           string `json:"error,omitempty"`
	Running         bool   `json:"running"`
	StartedAt       string `json:"started_at,omitempty"`
	CanUpdate       bool   `json:"can_update"`
}

var (
	updateMu        sync.Mutex
	updateCache     updateStatus
	updateCachedAt  time.Time
	updateStartedAt time.Time
	updateUnit      string
)

func isDevVersion(v string) bool {
	return strings.HasPrefix(strings.TrimSpace(strings.ToLower(v)), "dev")
}

// normalizeVersion strips a leading "v" and any pre-release/build suffix.
func normalizeVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(strings.ToLower(v)), "v")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	return v
}

// compareVersions compares dotted numeric versions: -1, 0 or 1.
func compareVersions(a, b string) int {
	pa := strings.Split(normalizeVersion(a), ".")
	pb := strings.Split(normalizeVersion(b), ".")
	for len(pa) < len(pb) {
		pa = append(pa, "0")
	}
	for len(pb) < len(pa) {
		pb = append(pb, "0")
	}
	for i := range pa {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

type ghRelease struct {
	TagName    string `json:"tag_name"`
	Prerelease bool   `json:"prerelease"`
	Draft      bool   `json:"draft"`
	Assets     []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func ghGetJSON(path string, out any) error {
	client := &http.Client{Timeout: updateHTTPTimeout}
	req, err := http.NewRequest(http.MethodGet, updateAPIBase+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", AppName+"/"+AppVersion)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(out)
}

var errNotFound = errors.New("not found")

func releaseHasBinaries(r ghRelease) bool {
	need := map[string]bool{"SHA256SUMS": false, "sahand-tunnel-linux-amd64": false, "sahand-tunnel-linux-arm64": false}
	for _, a := range r.Assets {
		if _, ok := need[a.Name]; ok {
			need[a.Name] = true
		}
	}
	for _, ok := range need {
		if !ok {
			return false
		}
	}
	return true
}

// latestStableRelease returns the newest usable stable tag, or "".
func latestStableRelease() (string, error) {
	var r ghRelease
	err := ghGetJSON("/repos/"+updateRepo+"/releases/latest", &r)
	if errors.Is(err, errNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if r.Draft || r.Prerelease || !releaseHasBinaries(r) || compareVersions(r.TagName, minStableVersion) < 0 {
		return "", nil
	}
	return r.TagName, nil
}

// latestDevCommit returns the short commit the "dev" tag points to.
func latestDevCommit() (string, error) {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := ghGetJSON("/repos/"+updateRepo+"/git/ref/tags/dev", &ref); err != nil {
		return "", err
	}
	if len(ref.Object.SHA) < 7 {
		return "", errors.New("dev tag has no commit")
	}
	return ref.Object.SHA[:7], nil
}

func checkForUpdate() updateStatus {
	st := updateStatus{Current: AppVersion, CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	stable := ""
	if !isDevVersion(AppVersion) {
		// A dev build keeps following dev; a release build follows stable.
		var err error
		if stable, err = latestStableRelease(); err != nil {
			st.Error = "could not reach GitHub: " + err.Error()
			return st
		}
	}
	if stable != "" {
		st.Channel = "stable"
		st.Latest = stable
		st.UpdateAvailable = compareVersions(stable, AppVersion) > 0
		return st
	}
	sha, err := latestDevCommit()
	if err != nil {
		st.Error = "could not reach GitHub: " + err.Error()
		return st
	}
	st.Channel = "dev"
	st.Latest = "dev-" + sha
	cur := strings.ToLower(strings.TrimSpace(AppVersion))
	st.UpdateAvailable = !isDevVersion(cur) || !strings.HasPrefix(strings.TrimPrefix(cur, "dev-"), sha)
	return st
}

func updateScriptAvailable() bool {
	if fi, err := os.Stat(updateScript); err != nil || fi.IsDir() {
		return false
	}
	_, err := exec.LookPath("systemd-run")
	return err == nil
}

// updateRunningLocked reports whether the transient update unit still runs.
func updateRunningLocked() bool {
	if updateUnit == "" {
		return false
	}
	if time.Since(updateStartedAt) > 15*time.Minute {
		return false
	}
	out, _ := exec.Command("systemctl", "is-active", updateUnit).Output()
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating"
}

func handleUpdate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		refresh := r.URL.Query().Get("refresh") == "1"
		updateMu.Lock()
		if refresh || updateCachedAt.IsZero() || time.Since(updateCachedAt) > updateCheckTTL || updateCache.Current != AppVersion {
			updateMu.Unlock()
			st := checkForUpdate()
			updateMu.Lock()
			updateCache = st
			updateCachedAt = time.Now()
		}
		st := updateCache
		st.Running = updateRunningLocked()
		if st.Running {
			st.StartedAt = updateStartedAt.UTC().Format(time.RFC3339)
		}
		updateMu.Unlock()
		st.CanUpdate = updateScriptAvailable()
		writeJSON(w, http.StatusOK, st)

	case http.MethodPost:
		// JSON only: a cross-site HTML form cannot send this content type.
		if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
			return
		}
		if !updateScriptAvailable() {
			http.Error(w, "update script or systemd-run not found; run the installer again from SSH", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Channel string `json:"channel"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		channel := "auto"
		if req.Channel == "stable" || req.Channel == "dev" {
			channel = req.Channel
		}

		updateMu.Lock()
		defer updateMu.Unlock()
		if updateRunningLocked() {
			http.Error(w, "an update is already running", http.StatusConflict)
			return
		}
		unit := fmt.Sprintf("sahand-tunnel-update-%d", time.Now().Unix())
		cmd := exec.Command("systemd-run",
			"--unit="+unit, "--collect", "--quiet",
			"--description=Sahand Tunnel update from the panel",
			"--setenv=SAHAND_NO_MENU=1",
			"--setenv=SAHAND_CHANNEL="+channel,
			updateScript)
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Printf("panel update: systemd-run failed: %v: %s", err, strings.TrimSpace(string(out)))
			http.Error(w, "could not start the update: "+strings.TrimSpace(string(out)), http.StatusInternalServerError)
			return
		}
		updateUnit = unit
		updateStartedAt = time.Now()
		updateCachedAt = time.Time{}
		log.Printf("panel update: started %s (channel %s, current %s)", unit, channel, AppVersion)
		writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "unit": unit, "from": AppVersion})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
