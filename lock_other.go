//go:build !linux

package main

// Hors Linux, rproxy ne sert qu'aux tests : pas de verrou entre processus.
func lockFile(string) (func(), error) {
	return func() {}, nil
}
