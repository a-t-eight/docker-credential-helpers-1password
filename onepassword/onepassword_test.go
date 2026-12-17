package onepassword

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker-credential-helpers/credentials"
)

const (
	fixtureVault = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	fixtureItem  = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	fixtureToken = "fixture-connect-token"
)

// The copied test executable doubles as op so the test exercises real process
// arguments and stdin on each supported OS.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "op" || filepath.Base(os.Args[0]) == "op.exe" {
		if err := runFixtureOP(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runFixtureOP(args []string) error {
	if len(args) < 2 || args[0] != "item" || os.Getenv("OP_CONNECT_HOST") != "" || os.Getenv("OP_CONNECT_TOKEN") != "" {
		return fmt.Errorf("unexpected fixture CLI or Connect environment leaked to op")
	}
	if !containsPair(args, "--vault", fixtureVault) {
		return fmt.Errorf("missing fixture vault")
	}
	path := "/v1/vaults/" + fixtureVault + "/items"
	operation := args[1]
	method := http.MethodGet
	var input io.Reader
	switch operation {
	case "list":
		if !containsPair(args, "--categories", "Login") {
			return fmt.Errorf("missing item category filter")
		}
	case "get":
		if !validID(args[2]) || !hasArg(args, "--reveal") {
			return fmt.Errorf("unexpected fixture get arguments")
		}
		path += "/" + args[2]
	case "create":
		if args[len(args)-1] != "-" || !containsPair(args, "--format", "json") {
			return fmt.Errorf("missing stdin template flag")
		}
		method, input = http.MethodPost, os.Stdin
	case "edit":
		if args[2] != fixtureItem || hasArg(args, "-") {
			return fmt.Errorf("edit takes the item ID followed by options and a piped template")
		}
		path += "/" + args[2]
		method, input = http.MethodPut, os.Stdin
	case "delete":
		if args[2] != fixtureItem || hasArg(args, "--force") {
			return fmt.Errorf("unexpected fixture erase arguments")
		}
		path += "/" + args[2]
		method = http.MethodDelete
	default:
		return fmt.Errorf("unknown fixture operation")
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "username=") || strings.HasPrefix(arg, "password=") {
			return fmt.Errorf("credential data was passed in process arguments")
		}
	}
	req, err := http.NewRequest(method, os.Getenv("FIXTURE_OP_URL")+path, input)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer fixture-op")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		// Treat remote diagnostics as potentially containing credentials.
		_, _ = io.Copy(os.Stderr, resp.Body)
		return fmt.Errorf("fixture op operation failed")
	}
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}

func containsPair(args []string, key, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key && args[i+1] == value {
			return true
		}
	}
	return false
}

func hasArg(args []string, target string) bool {
	for _, value := range args {
		if value == target {
			return true
		}
	}
	return false
}

type fixtureStore struct {
	mu               sync.Mutex
	item             item
	failList         bool
	failDetail       bool
	listResponse     string
	writeRequests    int
	writeResponse    string
	duplicate        bool
	omitOverviewURLs bool
	writes           int
}

func (s *fixtureStore) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	op := req.Header.Get("Authorization") == "Bearer fixture-op"
	if !op && req.Header.Get("Authorization") != "Bearer "+fixtureToken {
		http.Error(w, "fixture-sensitive-diagnostic", http.StatusUnauthorized)
		return
	}
	prefix := "/v1/vaults/" + fixtureVault + "/items"
	duplicatePath := prefix + "/cccccccccccccccccccccccccc"
	if req.URL.Path != prefix && req.URL.Path != prefix+"/"+fixtureItem && req.URL.Path != duplicatePath {
		http.NotFound(w, req)
		return
	}
	switch req.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		s.writeRequests++
	}
	switch req.Method {
	case http.MethodGet:
		if req.URL.Path == prefix {
			if s.failList {
				http.Error(w, "fixture-sensitive-diagnostic", http.StatusForbidden)
				return
			}
			if s.listResponse != "" {
				_, _ = io.WriteString(w, s.listResponse)
				return
			}
			result := []item{}
			if s.item.ID != "" {
				summary := s.item
				summary.Fields = nil
				if s.omitOverviewURLs {
					summary.URLs = nil
				}
				result = append(result, summary)
				if s.duplicate {
					summary.ID = "cccccccccccccccccccccccccc"
					result = append(result, summary)
				}
			}
			_ = json.NewEncoder(w).Encode(result)
			return
		}
		if s.failDetail {
			http.Error(w, "fixture-sensitive-diagnostic", http.StatusForbidden)
			return
		}
		if s.item.ID == "" {
			http.NotFound(w, req)
			return
		}
		entry := s.item
		if req.URL.Path == duplicatePath {
			if !s.duplicate {
				http.NotFound(w, req)
				return
			}
			entry.ID = "cccccccccccccccccccccccccc"
		}
		_ = json.NewEncoder(w).Encode(entry)
	case http.MethodPost:
		var entry item
		if req.URL.Path != prefix || json.NewDecoder(req.Body).Decode(&entry) != nil || entry.Vault.ID != fixtureVault || s.item.ID != "" {
			http.Error(w, "invalid fixture create", http.StatusBadRequest)
			return
		}
		s.writes++
		entry.ID = fixtureItem
		s.item = entry
		s.sendWriteResult(w)
	case http.MethodPut:
		var entry item
		if !op || json.NewDecoder(req.Body).Decode(&entry) != nil || entry.ID != fixtureItem || entry.Vault.ID != fixtureVault || s.item.ID == "" {
			http.Error(w, "invalid fixture edit", http.StatusBadRequest)
			return
		}
		s.writes++
		s.item = entry
		s.sendWriteResult(w)
	case http.MethodPatch:
		var changes []struct{ Op, Path, Value string }
		if op || req.Header.Get("Content-Type") != "application/json" || json.NewDecoder(req.Body).Decode(&changes) != nil || len(changes) != 2 ||
			changes[0].Op != "replace" || changes[0].Path != "/fields/username/value" ||
			changes[1].Op != "replace" || changes[1].Path != "/fields/password/value" || s.item.ID == "" {
			http.Error(w, "invalid fixture patch", http.StatusBadRequest)
			return
		}
		user, secret, err := s.item.credentialFields()
		if err != nil {
			http.Error(w, "invalid fixture credentials", http.StatusBadRequest)
			return
		}
		s.writes++
		s.item.Fields[user].Value, s.item.Fields[secret].Value = changes[0].Value, changes[1].Value
		s.sendWriteResult(w)
	case http.MethodDelete:
		if s.item.ID == "" || req.URL.Path == prefix {
			http.NotFound(w, req)
			return
		}
		s.writes++
		s.item = item{}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *fixtureStore) sendWriteResult(w http.ResponseWriter) {
	if s.writeResponse != "" {
		_, _ = io.WriteString(w, s.writeResponse)
		return
	}
	_ = json.NewEncoder(w).Encode(s.item)
}

func startFixture(t *testing.T) *fixtureStore {
	t.Helper()
	state := &fixtureStore{}
	server := httptest.NewServer(state)
	t.Cleanup(server.Close)

	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	name := "op"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dest, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(dest, src)
	closeErr := dest.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("copy fixture op: %v, %v", copyErr, closeErr)
	}

	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FIXTURE_OP_URL", server.URL)
	t.Setenv("OP_CONNECT_HOST", server.URL)
	t.Setenv("OP_CONNECT_TOKEN", fixtureToken)
	t.Setenv("OP_VAULT", fixtureVault)
	t.Setenv("OP_CONNECT_VAULT", "")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "")
	return state
}

func TestInterchangeability(t *testing.T) {
	for _, pair := range [][2]string{{direct, Connect}, {Connect, direct}} {
		t.Run(pair[0]+"_to_"+pair[1], func(t *testing.T) {
			state := startFixture(t)
			helper := OnePassword{}
			t.Setenv("OP_HELPER_BACKEND", pair[0])
			initial := credentials.Credentials{ServerURL: "registry-1.docker.io", Username: "<token>", Secret: " first \t\n"}
			if err := helper.Add(&initial); err != nil {
				t.Fatal(err)
			}
			state.mu.Lock()
			state.item.Tags = append(state.item.Tags, "test-metadata")
			state.item.Fields = append(state.item.Fields, field{ID: "notesPlain", Type: "STRING", Purpose: "NOTES", Value: "original notes"})
			state.omitOverviewURLs = true
			state.mu.Unlock()

			t.Setenv("OP_HELPER_BACKEND", pair[1])
			user, secret, err := helper.Get(dockerHubKey)
			if err != nil || user != initial.Username || secret != initial.Secret {
				t.Fatalf("cross-backend read did not preserve credentials: %v", err)
			}
			list, err := helper.List()
			if err != nil || len(list) != 1 || list[dockerHubKey] != initial.Username {
				t.Fatalf("list did not produce the canonical Hub entry: %v", err)
			}
			next := credentials.Credentials{ServerURL: "docker.io", Username: " second ", Secret: " second \t"}
			if err := helper.Add(&next); err != nil {
				t.Fatal(err)
			}
			if err := helper.Add(&next); err != nil {
				t.Fatal(err)
			}
			t.Setenv("OP_HELPER_BACKEND", pair[0])
			user, secret, err = helper.Get("index.docker.io/v1")
			if err != nil || user != next.Username || secret != next.Secret {
				t.Fatalf("cross-backend read did not preserve the update: %v", err)
			}
			state.mu.Lock()
			unchanged := state.item.ID == fixtureItem && len(state.item.Tags) == 3 && len(state.item.Fields) == 3 && state.item.Fields[2].Value == "original notes" && state.writes == 2
			state.mu.Unlock()
			if !unchanged {
				t.Fatal("update recreated the item or changed unrelated metadata")
			}
			t.Setenv("OP_HELPER_BACKEND", pair[1])
			if err := helper.Delete(dockerHubKey); err != nil {
				t.Fatal(err)
			}
			if err := helper.Delete(dockerHubKey); err != nil {
				t.Fatal(err)
			}
			t.Setenv("OP_HELPER_BACKEND", pair[0])
			if _, _, err := helper.Get("registry-1.docker.io"); !credentials.IsErrCredentialsNotFound(err) {
				t.Fatalf("erase did not propagate: %v", err)
			}
		})
	}
}

func TestFailedLookupCannotWrite(t *testing.T) {
	for _, tc := range []struct {
		name, response       string
		failList, failDetail bool
	}{
		{name: "failed list", failList: true},
		{name: "failed detail", failDetail: true},
		{name: "null item", response: `[null]`},
		{name: "empty item", response: `[{}]`},
		{name: "missing category", response: `[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb"}]`},
		{name: "invalid ID", response: `[{"id":"invalid","category":"LOGIN"}]`},
	} {
		for _, mode := range []string{direct, Connect} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				state := startFixture(t)
				state.mu.Lock()
				state.failList = tc.failList
				state.failDetail = tc.failDetail
				state.listResponse = tc.response
				if tc.failDetail {
					state.item = item{
						ID: fixtureItem, Category: "LOGIN", Tags: []string{itemTag},
						URLs: []website{{Href: "https://registry.example:5000"}},
					}
				}
				state.mu.Unlock()
				t.Setenv("OP_HELPER_BACKEND", mode)

				h := OnePassword{}
				creds := credentials.Credentials{ServerURL: "registry.example:5000", Username: "synthetic", Secret: "fixture-secret"}
				_, _, getErr := h.Get(creds.ServerURL)
				for _, err := range []error{getErr, h.Add(&creds), h.Delete(creds.ServerURL)} {
					if err == nil || credentials.IsErrCredentialsNotFound(err) || strings.Contains(err.Error(), "fixture-sensitive-diagnostic") {
						t.Errorf("expected a sanitized lookup error, got %v", err)
					}
				}
				state.mu.Lock()
				defer state.mu.Unlock()
				if state.writeRequests != 0 {
					t.Fatalf("attempted %d vault writes after a failed lookup", state.writeRequests)
				}
			})
		}
	}
}

func TestDirectOutputLimit(t *testing.T) {
	state := startFixture(t)
	state.mu.Lock()
	// Valid empty JSON with enough trailing whitespace to exceed the cap.
	state.listResponse = "[]" + strings.Repeat(" ", maxResponseBytes-1)
	state.mu.Unlock()
	t.Setenv("OP_HELPER_BACKEND", direct)

	_, err := (OnePassword{}).List()
	if err == nil || !strings.Contains(err.Error(), "response exceeded the size limit") {
		t.Fatalf("expected the subprocess output cap to reject the response, got %v", err)
	}
}

func TestLookupDoesNotMutateLegacyOrDuplicateItems(t *testing.T) {
	state := startFixture(t)
	h := OnePassword{}
	t.Setenv("OP_HELPER_BACKEND", Connect)
	creds := credentials.Credentials{ServerURL: dockerHubKey, Username: "fixture-user", Secret: "fixture-secret"}
	if err := h.Add(&creds); err != nil {
		t.Fatal(err)
	}

	state.mu.Lock()
	state.item.Tags = []string{legacyTag}
	state.mu.Unlock()
	for _, mode := range []string{direct, Connect} {
		t.Setenv("OP_HELPER_BACKEND", mode)
		if _, _, err := h.Get(dockerHubKey); err != nil {
			t.Fatalf("expected a read-compatible legacy record in %s: %v", mode, err)
		}
		if err := h.Add(&creds); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("expected a managed-item error from store, got %v", err)
		}
		if err := h.Delete(dockerHubKey); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("expected a managed-item error from erase, got %v", err)
		}
	}

	state.mu.Lock()
	state.item.Tags = []string{itemTag, managedTag}
	state.duplicate = true
	state.mu.Unlock()
	for _, mode := range []string{direct, Connect} {
		t.Setenv("OP_HELPER_BACKEND", mode)
		if _, _, err := h.Get(dockerHubKey); err == nil || !strings.Contains(err.Error(), "multiple 1Password logins") {
			t.Fatalf("expected a duplicate error, got %v", err)
		}
		if _, err := h.List(); err == nil || !strings.Contains(err.Error(), "multiple 1Password logins") {
			t.Fatalf("expected a duplicate from list, got %v", err)
		}
		if err := h.Delete(dockerHubKey); err == nil || !strings.Contains(err.Error(), "multiple 1Password logins") {
			t.Fatalf("expected a duplicate from erase, got %v", err)
		}
	}

	state.mu.Lock()
	state.duplicate = false
	state.item.Passkeys = []json.RawMessage{json.RawMessage(`{}`)}
	state.mu.Unlock()
	if err := h.Add(&creds); err == nil || !strings.Contains(err.Error(), "passkeys") {
		t.Fatalf("expected a mixed-use error when updating a passkey item, got %v", err)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.writes != 1 {
		t.Fatal("a rejected operation modified the vault")
	}
}

func TestBackendSelection(t *testing.T) {
	for _, tc := range []struct {
		name, mode, legacyVault, serviceToken, connectToken string
		want                                                string
	}{
		{name: "auto connect", connectToken: fixtureToken},
		{name: "explicit direct", mode: direct, serviceToken: "fixture-service-token", connectToken: fixtureToken},
		{name: "explicit connect", mode: Connect, serviceToken: "fixture-service-token", connectToken: fixtureToken},
		{name: "mixed auth", connectToken: fixtureToken, serviceToken: "fixture-service-token", want: "set OP_HELPER_BACKEND"},
		{name: "partial config", want: "requires OP_CONNECT_HOST and OP_CONNECT_TOKEN"},
		{name: "conflicting vaults", connectToken: fixtureToken, legacyVault: "different", want: "must agree"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startFixture(t)
			t.Setenv("OP_HELPER_BACKEND", tc.mode)
			t.Setenv("OP_CONNECT_VAULT", tc.legacyVault)
			t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", tc.serviceToken)
			t.Setenv("OP_CONNECT_TOKEN", tc.connectToken)
			h := OnePassword{}
			if _, err := h.List(); tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
		})
	}
}

func TestParseRegistry(t *testing.T) {
	for input, want := range map[string]string{
		"docker.io":                              dockerHubKey,
		"registry-1.docker.io":                   dockerHubKey,
		"https://index.docker.io/v1/":            dockerHubKey,
		"https://Registry.Example:443":           "registry.example:443",
		"registry.example:5000":                  "registry.example:5000",
		"http://registry.example:5000/":          "registry.example:5000",
		"[::1]:5000":                             "[::1]:5000",
		"https://docker.io.example":              "docker.io.example",
		"registry-1.docker.io:5000":              "registry-1.docker.io:5000",
		"http://registry-1.docker.io":            "",
		"http://index.docker.io/v1/":             "",
		"http://docker.io":                       "",
		"http://docker.io:5000":                  "docker.io:5000",
		"https://[registry.example]":             "",
		"https://[127.0.0.1]":                    "",
		"registry.example/path":                  "",
		"https://alice:example@registry.example": "",
		"https://registry.example?":              "",
		"https://registry.example#bad":           "",
		"https://registry.example:0":             "",
		"https://registry.example:65536":         "",
		"https://registry.example:":              "",
		"ftp://registry.example":                 "",
		"":                                       "",
	} {
		t.Run(input, func(t *testing.T) {
			got, err := parseRegistry(input)
			if want == "" && err == nil || want != "" && (err != nil || got.key != want) {
				t.Fatalf("expected key %q, got %q (%v)", want, got.key, err)
			}
		})
	}
}

func TestConnectEndpointTransport(t *testing.T) {
	for _, tc := range []struct {
		host    string
		allowed bool
	}{
		{"https://connect.example.com", true},
		{"http://localhost:8080", true},
		{"http://127.0.0.1:8080", true},
		{"http://[::1]:8080", true},
		{"http://connect.example.com", false},
		{"http://localhost.example.com", false},
		{"http://10.0.0.1:8080", false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			_, err := newConnectBackend(context.Background(), tc.host, fixtureToken, fixtureVault)
			if (err == nil) != tc.allowed {
				t.Fatalf("unexpected transport policy result: %v", err)
			}
		})
	}
}

func TestWriteAcknowledgementMustMatch(t *testing.T) {
	for _, mode := range []string{direct, Connect} {
		t.Run(mode, func(t *testing.T) {
			state := startFixture(t)
			t.Setenv("OP_HELPER_BACKEND", mode)
			h := OnePassword{}
			creds := credentials.Credentials{ServerURL: dockerHubKey, Username: "fixture-user", Secret: "fixture-secret"}
			state.mu.Lock()
			state.writeResponse = "<html>fixture-sensitive-diagnostic</html>"
			state.mu.Unlock()
			if err := h.Add(&creds); err == nil || !strings.Contains(err.Error(), "did not confirm") || strings.Contains(err.Error(), "fixture-sensitive-diagnostic") {
				t.Fatalf("expected a sanitized error for the invalid write acknowledgement, got %v", err)
			}

			state.mu.Lock()
			previous, err := json.Marshal(state.item)
			state.writeResponse = string(previous)
			state.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			creds.Secret = "fixture-updated-secret"
			if err := h.Add(&creds); err == nil || !strings.Contains(err.Error(), "did not confirm") {
				t.Fatalf("expected rejection of a stale write acknowledgement, got %v", err)
			}
			state.mu.Lock()
			defer state.mu.Unlock()
			if state.writeRequests != 2 {
				t.Fatalf("unverified writes must not be retried; observed %d attempts", state.writeRequests)
			}
		})
	}
}
