package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Replace the native dialog before sending any requests, including malformed
// ones. These tests never open a dialog or access an SSH directory.
func stubSSHKeyPicker(s *Server, pick func(context.Context) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pickSSHKey = pick
}

func pickerRequest(t *testing.T, ctx context.Context, url, csrf, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(csrfHeaderName, csrf)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestSSHKeyPickerGuardAndPrivacy(t *testing.T) {
	eng, srv, base := newSignInTestServer(t)
	var invocations atomic.Int32
	chosen := filepath.Join(t.TempDir(), "ключ with spaces")
	stubSSHKeyPicker(srv, func(ctx context.Context) (string, error) {
		invocations.Add(1)
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) <= 0 || time.Until(deadline) > keyPickerTimeout {
			t.Error("missing picker deadline")
		}
		return chosen, nil
	})
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	url := base + "/api/connections/pick-ssh-key"
	post := func(token, params, body string, want int) string {
		t.Helper()
		resp, err := client.Do(pickerRequest(t, t.Context(), url+params, token, body))
		if err != nil {
			t.Fatal(err)
		}
		raw := readBody(t, resp)
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("picker response %d, want %d", resp.StatusCode, want)
		}
		if strings.Contains(raw, "private-marker") {
			t.Fatal("picker returned an argument, native error or partial path")
		}
		return raw
	}
	post("", "", "{}", http.StatusUnauthorized)
	csrf := signIn(t, srv, client, "/console")
	post("", "", "{}", http.StatusForbidden)
	post("invalid", "", "{}", http.StatusForbidden)
	getAPI(t, client, url, csrf).Body.Close()
	for _, body := range []string{"", "null", "[]", "{} {}", "true", "42", `{"path":"private-marker"}`,
		`{"command":"private-marker"}`, `{"args":[]}`, `{"anything":null}`} {
		post(csrf, "", body, http.StatusBadRequest)
	}
	post(csrf, "?dir=private-marker", "{}", http.StatusBadRequest)
	if invocations.Load() != 0 {
		t.Fatal("picker invoked without an authenticated, parameter-free POST")
	}
	checkPath := func(want string) {
		t.Helper()
		raw := post(csrf, "", "{}", http.StatusOK)
		var result map[string]string
		if err := json.Unmarshal([]byte(raw), &result); err != nil || len(result) != 1 || result["path"] != want {
			t.Fatalf("unexpected picker result: %v", err)
		}
	}
	checkPath(chosen)
	if invocations.Load() != 1 {
		t.Fatal("expected a single picker invocation")
	}
	stubSSHKeyPicker(srv, func(context.Context) (string, error) { return "", nil })
	checkPath("")
	for _, test := range []struct {
		path string
		err  error
		want int
	}{
		{"relative-private-marker", nil, http.StatusServiceUnavailable},
		{chosen + "\nprivate-marker", nil, http.StatusServiceUnavailable},
		{chosen + "\x00private-marker", nil, http.StatusServiceUnavailable},
		{chosen + "\xffprivate-marker", nil, http.StatusServiceUnavailable},
		{chosen + "private-marker", errors.New("native private-marker"), http.StatusServiceUnavailable},
		{chosen + "private-marker", context.DeadlineExceeded, http.StatusGatewayTimeout},
	} {
		stubSSHKeyPicker(srv, func(context.Context) (string, error) { return test.path, test.err })
		if raw := post(csrf, "", "{}", test.want); !strings.Contains(raw, "manually") {
			t.Fatalf("missing manual path fallback: %s", raw)
		}
	}
	report, err := eng.ListActivity(t.Context(), 100, false)
	if err != nil || len(report.Items) != 0 {
		t.Fatalf("choosing a path must not write to the audit log: %d rows, %v", len(report.Items), err)
	}
}

func TestSSHKeyPickerSingleDialogAndCancellation(t *testing.T) {
	for _, stop := range []string{"disconnect", "shutdown"} {
		t.Run(stop, func(t *testing.T) {
			_, srv, base := newSignInTestServer(t)
			started := make(chan struct{}, 1)
			stopped := make(chan error, 1)
			stubSSHKeyPicker(srv, func(ctx context.Context) (string, error) {
				started <- struct{}{}
				<-ctx.Done()
				stopped <- ctx.Err()
				return "", ctx.Err()
			})
			jar, _ := cookiejar.New(nil)
			client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
			url := base + "/api/connections/pick-ssh-key"
			csrf := signIn(t, srv, client, "/console")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := pickerRequest(t, ctx, url, csrf, "{}")
			done := make(chan struct{})
			go func() {
				defer close(done)
				if res, err := client.Do(first); err == nil {
					res.Body.Close()
				}
			}()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("picker did not start")
			}
			res, err := client.Do(pickerRequest(t, t.Context(), url, csrf, "{}"))
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusConflict || len(started) != 0 {
				t.Fatalf("concurrent picker returned %d", res.StatusCode)
			}
			if stop == "shutdown" {
				deadline, release := context.WithTimeout(t.Context(), 3*time.Second)
				defer release()
				if err := srv.Close(deadline); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			select {
			case err := <-stopped:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("picker stopped with %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("picker remained open")
			}
			<-done
		})
	}
}
