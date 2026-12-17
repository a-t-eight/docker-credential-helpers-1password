[![GitHub release](https://img.shields.io/github/release/docker/docker-credential-helpers.svg?style=flat-square)](https://github.com/docker/docker-credential-helpers/releases/latest)
[![PkgGoDev](https://img.shields.io/badge/go.dev-docs-007d9c?style=flat-square&logo=go&logoColor=white)](https://pkg.go.dev/github.com/docker/docker-credential-helpers)
[![Build Status](https://img.shields.io/github/actions/workflow/status/docker/docker-credential-helpers/build.yml?label=build&logo=github&style=flat-square)](https://github.com/docker/docker-credential-helpers/actions?query=workflow%3Abuild)
[![Codecov](https://img.shields.io/codecov/c/github/docker/docker-credential-helpers?logo=codecov&style=flat-square)](https://codecov.io/gh/docker/docker-credential-helpers)

## Introduction

docker-credential-helpers is a suite of programs to use native stores to keep Docker credentials safe.

## Installation

Go to the [Releases](https://github.com/docker/docker-credential-helpers/releases) page and download the binary that works better for you. Put that binary in your `$PATH`, so Docker can find it.

## Building

You can build the credential helpers using Docker:

```shell
# install emulators
$ docker run --privileged --rm tonistiigi/binfmt --install all

# create builder
$ docker buildx create --use

# build credential helpers from remote repository and output to ./bin/build
$ docker buildx bake "https://github.com/docker/docker-credential-helpers.git"

# or from local source
$ git clone https://github.com/docker/docker-credential-helpers.git
$ cd docker-credential-helpers
$ docker buildx bake
```

Or if the toolchain is already installed on your machine:

1. Download the source.

```shell
$ git clone https://github.com/docker/docker-credential-helpers.git
$ cd docker-credential-helpers
```

2.  Use `make` to build the program you want. That will leave an executable in the `bin` directory inside the repository.

```shell
$ make osxkeychain
```

3.  Put that binary in your `$PATH`, so Docker can find it.

```shell
$ cp bin/build/docker-credential-osxkeychain /usr/local/bin/
```

## Usage

### With the Docker Engine

Set the `credsStore` option in your `~/.docker/config.json` file with the suffix of the program you want to use. For instance, set it to `osxkeychain` if you want to use `docker-credential-osxkeychain`.

```json
{
  "credsStore": "osxkeychain"
}
```

### 1Password

Run `make 1password` to build `bin/build/docker-credential-1password` from this
fork. Put the binary on the Docker client's `PATH` and use `1password` as the
value of `credsStore` or of a registry entry in `credHelpers`.

```json
{
  "credHelpers": {"registry.example.com": "1password"}
}
```

Set `OP_VAULT` to a vault ID or name in the Docker client environment. The
direct backend passes the resolved ID to `op` as `--vault`. The Connect
backend scopes its requests to the same ID. Use the same vault ID when
switching modes. Select `OP_HELPER_BACKEND=direct` for the 1Password CLI (`op`)
with desktop integration or a service account. Select
`OP_HELPER_BACKEND=connect` for the Connect API and configure
`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`. Remote Connect endpoints require HTTPS.
Loopback endpoints may use HTTP. With no explicit selection, the helper uses
Connect when its configuration is present and direct access otherwise. Set the mode explicitly
when using both Connect and service-account credentials. The legacy
`onepassword-connect` executable selects Connect and accepts
`OP_CONNECT_VAULT` as an alias.

Both modes read Login items with the exact `docker-credential-helpers` tag and a
matching registry URL. Older Connect entries with the `docker-cred` tag also
need a matching `docker:<registry>` title. Docker Hub uses
`https://index.docker.io/v1/`. New items created by the helper carry the
`docker-credential-helpers-managed` tag. To allow updates or deletion of an
existing Login, first verify it is dedicated to the registry and has only the
built-in username, password and optional notes. Then add both helper tags in
1Password. Keep passkeys on separate items because `op` JSON edits can overwrite
them. For pulls or builds alone, a read-only vault credential is enough.

Docker logout deletes only a matching helper-managed item when the configured
identity has write access. Connect synchronizes changes with 1Password. Verify
a write is visible before switching modes for another write to the same key.

### With other command line applications

The sub-package [client](https://godoc.org/github.com/docker/docker-credential-helpers/client) includes
functions to call external programs from your own command line applications.

There are three things you need to know if you need to interact with a helper:

1. The name of the program to execute, for instance `docker-credential-osxkeychain`.
2. The server address to identify the credentials, for instance `https://example.com`.
3. The username and secret to store, when you want to store credentials.

You can see examples of each function in the [client](https://godoc.org/github.com/docker/docker-credential-helpers/client) documentation.

### Available programs

1. osxkeychain: Provides a helper to use the OS X keychain as credentials store.
2. secretservice: Provides a helper to use the D-Bus secret service as credentials store.
3. wincred: Provides a helper to use Windows credentials manager as store.
4. pass: Provides a helper to use `pass` as credentials store.

#### Note

`pass` needs to be configured for `docker-credential-pass` to work properly.
It must be initialized with a `gpg2` key ID. Make sure your GPG key exists is in `gpg2` keyring as `pass` uses `gpg2` instead of the regular `gpg`.

## Development

A credential helper can be any program that can read values from the standard input. We use the first argument in the command line to differentiate the kind of command to execute. There are four valid values:

- `store`: Adds credentials to the keychain. The payload in the standard input is a JSON document with `ServerURL`, `Username` and `Secret`.
- `get`: Retrieves credentials from the keychain. The payload in the standard input is the raw value for the `ServerURL`.
- `erase`: Removes credentials from the keychain. The payload in the standard input is the raw value for the `ServerURL`.
- `list`: Lists stored credentials. There is no standard input payload.

This repository also includes libraries to implement new credentials programs in Go. Adding a new helper program is pretty easy. You can see how the OS X keychain helper works in the [osxkeychain](osxkeychain) directory.

1. Implement the interface `credentials.Helper` in `YOUR_PACKAGE/`
2. Create a main program in `YOUR_PACKAGE/cmd/`.
3. Add make tasks to build your program and run tests.

## License

MIT. See [LICENSE](LICENSE) for more information.
