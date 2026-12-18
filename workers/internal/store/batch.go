package store

import (
	"strings"
	"unicode/utf8"
)

// BatchError returns the provider's per-item explanation as bounded data in a
// structured result. Hide echoed credentials before truncating the message to
// avoid leaking a credential prefix. Do not use this for public error strings.
func BatchError(message, credential, fallback string) string {
	if credential != "" {
		message = strings.ReplaceAll(message, credential, "[redacted]")
	}
	message = strings.TrimSpace(control.ReplaceAllString(message, " "))
	if message == "" {
		return fallback
	}
	if utf8.RuneCountInString(message) > 300 {
		return string([]rune(message)[:299]) + "…"
	}
	return message
}
