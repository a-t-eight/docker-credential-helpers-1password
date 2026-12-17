package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type connectBackend struct {
	base         *url.URL
	token, vault string
	client       *http.Client
}

func newConnectBackend(ctx context.Context, host, token, vault string) (*connectBackend, error) {
	base, err := url.Parse(host)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("OP_CONNECT_HOST must be an HTTP or HTTPS base URL")
	}
	if base.Scheme == "http" && !strings.EqualFold(base.Hostname(), "localhost") &&
		!net.ParseIP(base.Hostname()).IsLoopback() {
		return nil, errors.New("remote Connect endpoints require HTTPS")
	}
	b := &connectBackend{
		base: base, token: token, vault: vault,
		client: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if validID(vault) {
		return b, nil
	}
	data, err := b.request(ctx, http.MethodGet, http.StatusOK, nil, "v1", "vaults")
	if err != nil {
		return nil, err
	}
	var choices []struct{ ID, Name string }
	if json.Unmarshal(data, &choices) != nil || choices == nil {
		return nil, errors.New("Connect returned an invalid vault list")
	}
	var matched string
	for _, choice := range choices {
		if choice.Name == vault {
			if matched != "" || !validID(choice.ID) {
				return nil, errors.New("Connect vault name is ambiguous or invalid; configure the vault ID")
			}
			matched = choice.ID
		}
	}
	if matched == "" {
		return nil, errors.New("Connect could not find the configured vault")
	}
	b.vault = matched
	return b, nil
}

func (b *connectBackend) list(ctx context.Context) ([]item, error) {
	data, err := b.request(ctx, http.MethodGet, http.StatusOK, nil, "v1", "vaults", b.vault, "items")
	if err != nil {
		return nil, err
	}
	return decodeList(data, b.vault)
}

func (b *connectBackend) get(ctx context.Context, id string) (item, error) {
	data, err := b.request(ctx, http.MethodGet, http.StatusOK, nil, "v1", "vaults", b.vault, "items", id)
	if err != nil {
		return item{}, err
	}
	return decodeItem(data, b.vault, id)
}

func (b *connectBackend) create(ctx context.Context, entry item) error {
	data, err := newItemJSON(entry, b.vault)
	if err != nil {
		return err
	}
	response, err := b.request(ctx, http.MethodPost, http.StatusOK, data, "v1", "vaults", b.vault, "items")
	if err != nil {
		return err
	}
	return verifyWrite(response, b.vault, entry)
}

func (b *connectBackend) update(ctx context.Context, entry item, username, password int) error {
	type change struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value string `json:"value"`
	}
	changes := []change{
		{"replace", "/fields/" + entry.Fields[username].ID + "/value", entry.Fields[username].Value},
		{"replace", "/fields/" + entry.Fields[password].ID + "/value", entry.Fields[password].Value},
	}
	data, err := json.Marshal(changes)
	if err != nil {
		return errors.New("unable to encode the Connect item changes")
	}
	response, err := b.request(ctx, http.MethodPatch, http.StatusOK, data, "v1", "vaults", b.vault, "items", entry.ID)
	if err != nil {
		return err
	}
	return verifyWrite(response, b.vault, entry)
}

func (b *connectBackend) delete(ctx context.Context, id string) error {
	_, err := b.request(ctx, http.MethodDelete, http.StatusNoContent, nil, "v1", "vaults", b.vault, "items", id)
	return err
}

func (b *connectBackend) request(ctx context.Context, method string, status int, input []byte, path ...string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, b.base.JoinPath(path...).String(), bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("could not construct the Connect request")
	}
	request.Header.Set("Authorization", "Bearer "+b.token)
	request.Header.Set("Accept", "application/json")
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := b.client.Do(request)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) && requestErr.Timeout() {
			return nil, fmt.Errorf("Connect %s request timed out", method)
		}
		return nil, fmt.Errorf("Connect %s request failed; check the endpoint and connectivity", method)
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		return nil, fmt.Errorf("Connect %s failed with HTTP %d", method, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, errors.New("could not read the Connect response")
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("Connect response exceeded the size limit")
	}
	return data, nil
}
