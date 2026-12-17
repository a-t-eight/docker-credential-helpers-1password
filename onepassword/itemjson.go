package onepassword

import (
	"encoding/json"
	"errors"
	"slices"
)

func decodeList(data []byte, vault string) ([]item, error) {
	var entries []item
	if json.Unmarshal(data, &entries) != nil || entries == nil {
		return nil, errors.New("1Password returned an invalid item list")
	}
	for _, entry := range entries {
		if !validID(entry.ID) || entry.Category == "" {
			return nil, errors.New("1Password returned an invalid item summary")
		}
		if entry.Vault.ID != "" && entry.Vault.ID != vault {
			return nil, errors.New("1Password returned an item from a different vault")
		}
	}
	return entries, nil
}

func decodeItem(data []byte, vault, id string) (item, error) {
	var entry item
	if json.Unmarshal(data, &entry) != nil || entry.ID != id || entry.Vault.ID != vault {
		return item{}, errors.New("1Password returned an invalid item or unexpected item or vault ID")
	}
	entry.Raw = data
	return entry, nil
}

func newItemJSON(entry item, vault string) ([]byte, error) {
	entry.Vault.ID = vault
	data, err := json.Marshal(entry)
	if err != nil {
		return nil, errors.New("unable to encode the new 1Password item")
	}
	return data, nil
}

// Verify the backend's acknowledgement without forwarding its body to Docker.
func verifyWrite(data []byte, vault string, expected item) error {
	unverified := errors.New("1Password did not confirm the requested item write; check the vault before retrying")
	var entry item
	if json.Unmarshal(data, &entry) != nil || !validID(entry.ID) || entry.Vault.ID != vault ||
		(expected.ID != "" && entry.ID != expected.ID) || !entry.registryLogin() ||
		!slices.Contains(entry.Tags, itemTag) || !slices.Contains(entry.Tags, managedTag) ||
		!slices.Equal(entry.registryKeys(), expected.registryKeys()) {
		return unverified
	}
	username, password, err := entry.credentialFields()
	expectedUser, expectedPassword, expectedErr := expected.credentialFields()
	if err != nil || expectedErr != nil || entry.Fields[username].Value != expected.Fields[expectedUser].Value ||
		entry.Fields[password].Value != expected.Fields[expectedPassword].Value {
		return unverified
	}
	return nil
}
