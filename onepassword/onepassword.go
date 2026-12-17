// Package onepassword implements the Docker credential helper for 1Password.
package onepassword

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/docker/docker-credential-helpers/credentials"
)

const (
	// Connect forces Connect mode for the legacy credential helper executable.
	Connect    = "connect"
	direct     = "direct"
	itemTag    = "docker-credential-helpers"
	legacyTag  = "docker-cred"
	managedTag = "docker-credential-helpers-managed"
)

type backend interface {
	list(context.Context) ([]item, error)
	get(context.Context, string) (item, error)
	create(context.Context, item) error
	update(context.Context, item, int, int) error
	delete(context.Context, string) error
}

// OnePassword selects the configured backend per Docker helper invocation.
// The zero value uses OP_HELPER_BACKEND or infers it from Connect settings.
type OnePassword struct{ Backend string }

var _ credentials.Helper = OnePassword{}

type item struct {
	ID       string            `json:"id,omitempty"`
	Title    string            `json:"title,omitempty"`
	Category string            `json:"category,omitempty"`
	State    string            `json:"state,omitempty"`
	Trashed  bool              `json:"trashed,omitempty"`
	Passkeys []json.RawMessage `json:"passkeys,omitempty"`
	Tags     []string          `json:"tags,omitempty"`
	URLs     []website         `json:"urls,omitempty"`
	Fields   []field           `json:"fields,omitempty"`
	Vault    struct {
		ID string `json:"id"`
	} `json:"vault"`
	Sections []json.RawMessage `json:"sections,omitempty"`
	Files    []json.RawMessage `json:"files,omitempty"`
	Raw      json.RawMessage   `json:"-"`
}

type website struct {
	Href    string `json:"href"`
	Primary bool   `json:"primary,omitempty"`
}

type field struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
	Label   string `json:"label,omitempty"`
	Value   string `json:"value"`
	Section *struct {
		ID string `json:"id"`
	} `json:"section,omitempty"`
}

// CheckInitialized reports whether the configured backend can be constructed.
func (h OnePassword) CheckInitialized() bool {
	_, cancel, _, err := h.open()
	if err != nil {
		return false
	}
	cancel()
	return true
}

func (h OnePassword) open() (context.Context, context.CancelFunc, backend, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	b, err := h.backend(ctx, os.Getenv)
	if err != nil {
		cancel()
	}
	return ctx, cancel, b, err
}

func (h OnePassword) backend(ctx context.Context, getenv func(string) string) (backend, error) {
	mode := getenv("OP_HELPER_BACKEND")
	if h.Backend != "" {
		if mode != "" && mode != h.Backend {
			return nil, errors.New("backend selection conflicts with the legacy Connect helper")
		}
		mode = h.Backend
	}

	host, token := getenv("OP_CONNECT_HOST"), getenv("OP_CONNECT_TOKEN")
	if mode == "" {
		mode = direct
		if host != "" || token != "" {
			if getenv("OP_SERVICE_ACCOUNT_TOKEN") != "" {
				return nil, errors.New("set OP_HELPER_BACKEND when both Connect and service account settings are present")
			}
			mode = Connect
		}
	}

	vault := strings.TrimSpace(getenv("OP_VAULT"))
	switch mode {
	case direct:
		if vault == "" {
			return nil, errors.New("set OP_VAULT to a 1Password vault ID or name")
		}
		return newOPBackend(ctx, vault)
	case Connect:
		if host == "" || token == "" {
			return nil, errors.New("Connect requires OP_CONNECT_HOST and OP_CONNECT_TOKEN")
		}
		legacyVault := strings.TrimSpace(getenv("OP_CONNECT_VAULT"))
		if vault != "" && legacyVault != "" && vault != legacyVault {
			return nil, errors.New("OP_VAULT and OP_CONNECT_VAULT must agree when both are set")
		}
		if vault == "" {
			vault = legacyVault
		}
		if vault == "" {
			return nil, errors.New("set OP_VAULT to a 1Password vault ID or name")
		}
		return newConnectBackend(ctx, host, token, vault)
	default:
		return nil, errors.New("OP_HELPER_BACKEND must be direct or connect")
	}
}

func (h OnePassword) Get(serverURL string) (string, string, error) {
	registry, err := parseRegistry(serverURL)
	if err != nil {
		return "", "", err
	}
	ctx, cancel, b, err := h.open()
	if err != nil {
		return "", "", err
	}
	defer cancel()

	found, err := find(ctx, b, registry.key)
	if err != nil {
		return "", "", err
	}
	if found == nil {
		return "", "", credentials.NewErrCredentialsNotFound()
	}
	username, password, err := found.credentialFields()
	if err != nil {
		return "", "", err
	}
	user, secret := found.Fields[username].Value, found.Fields[password].Value
	if user == "" || secret == "" {
		return "", "", errors.New("1Password registry item has an empty username or password")
	}
	return user, secret, nil
}

func (h OnePassword) List() (map[string]string, error) {
	ctx, cancel, b, err := h.open()
	if err != nil {
		return nil, err
	}
	defer cancel()

	items, err := lookup(ctx, b, "")
	if err != nil {
		return nil, err
	}
	result := make(map[string]string, len(items))
	for key, entry := range items {
		username, password, err := entry.credentialFields()
		if err != nil {
			return nil, err
		}
		if entry.Fields[username].Value == "" || entry.Fields[password].Value == "" {
			return nil, errors.New("1Password registry item has an empty username or password")
		}
		result[key] = entry.Fields[username].Value
	}
	return result, nil
}

func (h OnePassword) Add(creds *credentials.Credentials) error {
	if creds == nil || creds.Username == "" || creds.Secret == "" {
		return errors.New("a Docker username and secret are required")
	}
	registry, err := parseRegistry(creds.ServerURL)
	if err != nil {
		return err
	}
	ctx, cancel, b, err := h.open()
	if err != nil {
		return err
	}
	defer cancel()

	found, err := find(ctx, b, registry.key)
	if err != nil {
		return err
	}
	if found == nil {
		return b.create(ctx, item{
			Title: "docker:" + registry.authority, Category: "LOGIN",
			Tags: []string{itemTag, managedTag},
			URLs: []website{{Href: registry.website, Primary: true}},
			Fields: []field{
				{ID: "username", Type: "STRING", Purpose: "USERNAME", Label: "username", Value: creds.Username},
				{ID: "password", Type: "CONCEALED", Purpose: "PASSWORD", Label: "password", Value: creds.Secret},
			},
		})
	}
	if err := found.requireManaged(); err != nil {
		return err
	}
	username, password, err := found.credentialFields()
	if err != nil {
		return err
	}
	if found.Fields[username].Value == creds.Username && found.Fields[password].Value == creds.Secret {
		return nil
	}
	found.Fields[username].Value = creds.Username
	found.Fields[password].Value = creds.Secret
	return b.update(ctx, *found, username, password)
}

func (h OnePassword) Delete(serverURL string) error {
	registry, err := parseRegistry(serverURL)
	if err != nil {
		return err
	}
	ctx, cancel, b, err := h.open()
	if err != nil {
		return err
	}
	defer cancel()

	found, err := find(ctx, b, registry.key)
	if err != nil || found == nil {
		return err
	}
	if err := found.requireManaged(); err != nil {
		return err
	}
	return b.delete(ctx, found.ID)
}

func find(ctx context.Context, b backend, key string) (*item, error) {
	items, err := lookup(ctx, b, key)
	if err != nil {
		return nil, err
	}
	entry, ok := items[key]
	if !ok {
		return nil, nil
	}
	return &entry, nil
}

func lookup(ctx context.Context, b backend, wanted string) (map[string]item, error) {
	entries, err := b.list(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[string]item)
	for _, overview := range entries {
		if !overview.registryLogin() {
			continue
		}
		if wanted != "" && len(overview.URLs) != 0 && !slices.Contains(overview.registryKeys(), wanted) {
			continue
		}
		entry, err := b.get(ctx, overview.ID)
		if err != nil {
			return nil, err
		}
		if entry.ID != overview.ID || !entry.registryLogin() {
			return nil, errors.New("1Password item changed during registry lookup")
		}
		keys := entry.registryKeys()
		if len(keys) == 0 {
			return nil, errors.New("a tagged 1Password Login has no valid registry URL")
		}
		if wanted != "" && !slices.Contains(keys, wanted) {
			if len(overview.URLs) != 0 {
				return nil, errors.New("1Password item URL changed during registry lookup")
			}
			continue
		}
		if len(keys) != 1 {
			return nil, errors.New("a tagged 1Password Login matches multiple registries")
		}
		key := keys[0]
		if !slices.Contains(entry.Tags, itemTag) && !entry.hasLegacyTitle(key) {
			return nil, errors.New("a legacy 1Password registry item has a title that does not match its URL")
		}
		if previous, ok := result[key]; ok && previous.ID != entry.ID {
			return nil, errors.New("multiple 1Password logins match the requested registry")
		}
		result[key] = entry
	}
	return result, nil
}

func (i item) registryLogin() bool {
	active := !i.Trashed && (i.State == "" || i.State == "ACTIVE")
	return active && i.Category == "LOGIN" && (slices.Contains(i.Tags, itemTag) || slices.Contains(i.Tags, legacyTag))
}

// The old Connect helper identified its docker-cred items by this title.
func (i item) hasLegacyTitle(key string) bool {
	if key == dockerHubKey {
		return i.Title == "docker:registry-1.docker.io"
	}
	return i.Title == "docker:"+key
}

func (i item) registryKeys() []string {
	var keys []string
	for _, site := range i.URLs {
		server, err := parseRegistry(site.Href)
		if err == nil && !slices.Contains(keys, server.key) {
			keys = append(keys, server.key)
		}
	}
	return keys
}

func (i item) credentialFields() (int, int, error) {
	username, password := -1, -1
	for index, f := range i.Fields {
		switch {
		case f.Section == nil && f.Purpose == "USERNAME":
			if username != -1 {
				return -1, -1, errors.New("1Password registry item has duplicate username fields")
			}
			username = index
		case f.Section == nil && f.Purpose == "PASSWORD":
			if password != -1 {
				return -1, -1, errors.New("1Password registry item has duplicate password fields")
			}
			password = index
		}
	}
	if username == -1 || password == -1 {
		return -1, -1, errors.New("1Password registry item needs built-in username and password fields")
	}
	return username, password, nil
}

func (i item) requireManaged() error {
	if !slices.Contains(i.Tags, itemTag) || !slices.Contains(i.Tags, managedTag) {
		return errors.New("the 1Password registry item is read-only until it is explicitly marked docker-credential-helpers-managed")
	}
	for _, website := range i.URLs {
		if _, err := parseRegistry(website.Href); err != nil {
			return errors.New("the managed 1Password item has a non-registry website")
		}
	}
	if len(i.Sections) != 0 || len(i.Files) != 0 || len(i.Passkeys) != 0 {
		return errors.New("the managed 1Password item has additional sections, files or passkeys")
	}
	for _, f := range i.Fields {
		switch {
		case f.Section == nil && f.ID == "username" && f.Type == "STRING" && f.Purpose == "USERNAME":
		case f.Section == nil && f.ID == "password" && f.Type == "CONCEALED" && f.Purpose == "PASSWORD":
		case f.Section == nil && f.ID == "notesPlain" && f.Type == "STRING" && f.Purpose == "NOTES":
		default:
			return errors.New("the managed 1Password item has additional or unsupported fields")
		}
	}
	_, _, err := i.credentialFields()
	return err
}

func validID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
