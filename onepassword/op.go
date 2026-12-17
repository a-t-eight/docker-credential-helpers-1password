package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

const maxResponseBytes = 16 << 20

type opBackend struct {
	path, vault string
	env         []string
}

func newOPBackend(ctx context.Context, vault string) (*opBackend, error) {
	path, err := exec.LookPath("op")
	if err != nil {
		return nil, errors.New("1Password CLI (op) was not found on PATH")
	}
	op := &opBackend{path: path, vault: vault}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(name, "OP_CONNECT_HOST") && !strings.EqualFold(name, "OP_CONNECT_TOKEN") {
			op.env = append(op.env, entry)
		}
	}
	if validID(vault) {
		return op, nil
	}
	data, err := op.run(ctx, nil, "vault", "get", "--format", "json", "--", vault)
	if err != nil {
		return nil, err
	}
	var resolved struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(data, &resolved) != nil || !validID(resolved.ID) {
		return nil, errors.New("1Password CLI did not return a valid vault ID")
	}
	op.vault = resolved.ID
	return op, nil
}

func (op *opBackend) list(ctx context.Context) ([]item, error) {
	data, err := op.run(ctx, nil, "item", "list", "--vault", op.vault, "--categories", "Login", "--include-archive=false", "--format", "json")
	if err != nil {
		return nil, err
	}
	return decodeList(data, op.vault)
}

func (op *opBackend) get(ctx context.Context, id string) (item, error) {
	data, err := op.run(ctx, nil, "item", "get", id, "--vault", op.vault, "--include-archive=false", "--reveal", "--format", "json")
	if err != nil {
		return item{}, err
	}
	return decodeItem(data, op.vault, id)
}

func (op *opBackend) create(ctx context.Context, entry item) error {
	data, err := newItemJSON(entry, op.vault)
	if err != nil {
		return err
	}
	response, err := op.run(ctx, data, "item", "create", "--vault", op.vault, "--reveal", "--format", "json", "-")
	if err != nil {
		return err
	}
	return verifyWrite(response, op.vault, entry)
}

func (op *opBackend) update(ctx context.Context, entry item, username, password int) error {
	var document map[string]json.RawMessage
	if json.Unmarshal(entry.Raw, &document) != nil || document == nil {
		return errors.New("unable to edit the 1Password item JSON safely")
	}
	var fields []map[string]json.RawMessage
	if json.Unmarshal(document["fields"], &fields) != nil || len(fields) != len(entry.Fields) {
		return errors.New("unable to edit the 1Password item fields safely")
	}
	fields[username]["value"], _ = json.Marshal(entry.Fields[username].Value)
	fields[password]["value"], _ = json.Marshal(entry.Fields[password].Value)
	updated, err := json.Marshal(fields)
	if err != nil {
		return errors.New("unable to encode the updated 1Password item fields")
	}
	document["fields"] = updated
	data, err := json.Marshal(document)
	if err != nil {
		return errors.New("unable to encode the updated 1Password item")
	}
	response, err := op.run(ctx, data, "item", "edit", entry.ID, "--vault", op.vault, "--reveal", "--format", "json")
	if err != nil {
		return err
	}
	return verifyWrite(response, op.vault, entry)
}

func (op *opBackend) delete(ctx context.Context, id string) error {
	_, err := op.run(ctx, nil, "item", "delete", id, "--vault", op.vault)
	return err
}

func (op *opBackend) run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, op.path, args...)
	cmd.Env = op.env
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	stdout := boundedOutput{}
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	operation := strings.Join(args[:2], " ")
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("1Password CLI %s exceeded its deadline", operation)
		}
		if stdout.exceeded {
			return nil, fmt.Errorf("1Password CLI %s response exceeded the size limit", operation)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("1Password CLI %s failed (exit %d); check sign-in and vault access", operation, exit.ExitCode())
		}
		return nil, fmt.Errorf("could not run 1Password CLI %s", operation)
	}
	return stdout.buf.Bytes(), nil
}

type boundedOutput struct {
	// A named field keeps io.Copy from selecting bytes.Buffer.ReadFrom
	// and bypassing Write's size check for subprocess output.
	buf      bytes.Buffer
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > maxResponseBytes-b.buf.Len() {
		b.exceeded = true
		return 0, errors.New("1Password CLI response exceeded the size limit")
	}
	return b.buf.Write(p)
}
