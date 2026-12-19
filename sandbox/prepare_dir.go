package sandbox

import (
	"log"
	"os"
)

// prepareWorkerDir creates dir and makes it writable by the worker uid (10001).
// On Docker Desktop / macOS virtiofs, Chown often fails with "operation not
// permitted"; a silent ignore left /workspace owned by the host user so Bash
// could not create i4/i5/main and intents paused without an obvious cause.
// When Chown fails we chmod 0777 as a last resort and log loudly — weaker
// isolation on that path, but the worker can run.
func prepareWorkerDir(kind, dir string) {
	if err := os.MkdirAll(dir, 0o775); err != nil {
		log.Printf("[runner] mkdir %s %s: %v", kind, dir, err)
		return
	}
	if err := os.Chown(dir, WorkerUID, WorkerGID); err != nil {
		log.Printf("[runner] chown %s %s to %d:%d failed: %v", kind, dir, WorkerUID, WorkerGID, err)
	} else {
		return
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		log.Printf("[runner] chmod 0777 %s %s after chown failure also failed: %v — worker uid %d likely cannot write /workspace", kind, dir, err, WorkerUID)
		return
	}
	log.Printf("[runner] WARNING: %s %s is world-writable (0777) because chown to uid %d failed; on Docker Desktop/macOS prefer a named volume for task dirs (docker-compose.desktop.yml / orbstack.yml) instead of host bind mounts", kind, dir, WorkerUID)
}
