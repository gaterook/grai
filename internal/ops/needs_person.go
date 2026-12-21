package ops

import (
	"errors"
	"fmt"
)

// ErrNeedsPerson marks a refusal of something only the person decides, in GRAI's own
// signed-in page: approving a request, trusting a changed host key, committing a draft at
// once, turning a connection back on, or setting a person-only setting. No other channel
// proves a person, the CLI included: a program in a terminal can run it. Every such refusal
// is also ErrAccessDenied. errors.Is does not cross JSON, so a channel that relays the
// refusal (the daemon's socket) gives it a code of its own.
var ErrNeedsPerson = errors.New("ops: only the person can do this, in GRAI's page")

// needsPersonError is an ErrNeedsPerson refusal with its own text.
type needsPersonError struct{ text string }

func (e *needsPersonError) Error() string { return e.text }

// Is makes the refusal both ErrNeedsPerson and ErrAccessDenied.
func (e *needsPersonError) Is(target error) bool {
	return target == ErrNeedsPerson || target == ErrAccessDenied
}

// NeedsPersonf returns an ErrNeedsPerson refusal that reads as the formatted text.
func NeedsPersonf(format string, args ...any) error {
	return &needsPersonError{text: fmt.Sprintf(format, args...)}
}
