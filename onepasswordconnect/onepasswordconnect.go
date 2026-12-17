// Package onepasswordconnect keeps the original Connect-only helper entry point.
package onepasswordconnect

import (
	"github.com/docker/docker-credential-helpers/credentials"
	"github.com/docker/docker-credential-helpers/onepassword"
)

type Onepasswordconnect struct{}

var _ credentials.Helper = Onepasswordconnect{}

func (Onepasswordconnect) Add(creds *credentials.Credentials) error {
	return onepassword.OnePassword{Backend: onepassword.Connect}.Add(creds)
}

func (Onepasswordconnect) Delete(serverURL string) error {
	return onepassword.OnePassword{Backend: onepassword.Connect}.Delete(serverURL)
}

func (Onepasswordconnect) Get(serverURL string) (string, string, error) {
	return onepassword.OnePassword{Backend: onepassword.Connect}.Get(serverURL)
}

func (Onepasswordconnect) List() (map[string]string, error) {
	return onepassword.OnePassword{Backend: onepassword.Connect}.List()
}
