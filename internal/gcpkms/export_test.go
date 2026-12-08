package gcpkms

import "time"

// SetTokenTimeout shortens the token time limit for one test.
func SetTokenTimeout(d time.Duration) (restore func()) {
	old := tokenTimeout
	tokenTimeout = d
	return func() { tokenTimeout = old }
}
