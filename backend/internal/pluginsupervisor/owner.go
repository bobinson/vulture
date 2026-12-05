package pluginsupervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
)

// OwnerLabel marks a plugin container with the install that started it.
// Container names (vulture-agent-<plugin>) are the same for every install,
// and two installs on one machine share one docker daemon, so the name alone
// cannot say whose a container is.
const OwnerLabel = "vulture.owner"

// OwnerFor is an install's owner id: a hash of where its data lives, the
// Postgres DSN when set, else the SQLite file's absolute path. One install
// gets the same id on every start, and two native installs on one host keep
// their data in different places, so they get different ids. Two docker
// compose stacks would not: each backend sees the same DSN (host `postgres`)
// or the same /data path. That is safe today only because the compose backend
// has no docker CLI and no docker socket, so it runs no plugins. Hashed,
// because a label is readable by anyone who can run `docker inspect`, and a
// DSN may carry a password. No database location (in-memory) gives "".
func OwnerFor(dsn, dbPath string) string {
	identity := dsn
	if identity == "" && dbPath != "" {
		identity, _ = filepath.Abs(dbPath)
	}
	if identity == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("vulture-plugin-owner/v1:" + identity))
	return "v1-" + hex.EncodeToString(sum[:8])
}

// buildOwnerArgs labels the container with its owner, when there is one.
func buildOwnerArgs(opts Options) []string {
	if opts.Owner == "" {
		return nil
	}
	return []string{"--label", OwnerLabel + "=" + opts.Owner}
}

// foreignRunning reports whether a container named name is running for
// another install (another owner, or no owner label: an older build). A
// failed `docker ps` reports false, which keeps the behaviour from before
// ownership: the caller goes on to act on the name.
func (s *Supervisor) foreignRunning(ctx context.Context, name string) bool {
	rcs, err := s.docker.PS(ctx)
	if err != nil {
		return false
	}
	for _, rc := range rcs {
		if rc.Name == name {
			return rc.Owner != s.opts.Owner
		}
	}
	return false
}

// heldByAnotherInstall is the failure detail for a plugin whose container
// name another install's running container holds.
func heldByAnotherInstall(name string) string {
	return fmt.Sprintf("container %s is running for another Vulture install (or an older build); "+
		"it was left running. Stop that install's plugin, or remove the container with "+
		"`docker rm -f %s`, then restart this one", name, name)
}
