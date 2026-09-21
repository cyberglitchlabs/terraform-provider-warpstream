package api

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// TestDoRequestDoesNotLogSecrets guards the redaction in doRequest. Go's stdlib log goes to
// this plugin's stderr, which go-plugin forwards into Terraform's log stream at TF_LOG=debug,
// so a dumped request or response body publishes service-account passwords and API key
// secrets into any debug run or CI log. Offline: httptest server, no credentials needed.
func TestDoRequestDoesNotLogSecrets(t *testing.T) {
	const pwCanary = "PASSWORD-CANARY-bbbb2222"
	const keyCanary = "APIKEY-CANARY-aaaa1111"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ccid_1","username":"u1","password":"` + pwCanary + `"}`))
	}))
	defer srv.Close()

	var buf bytes.Buffer
	// no t.Parallel: mutates the global logger.
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	tok := keyCanary
	c, err := NewClient(srv.URL, &tok, "test")
	if err != nil {
		t.Fatal(err)
	}
	// retryablehttp has its own logger, not the default one.
	c.HTTPClient.Logger = log.New(&buf, "", 0)

	pw := pwCanary
	_, err = c.CreateCredentials("x", true, false, &pw, VirtualCluster{ID: "vci_1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	got := buf.String()
	if strings.Contains(got, pwCanary) {
		t.Errorf("password canary present in log:\n%s", got)
	}
	if strings.Contains(got, keyCanary) {
		t.Errorf("api key canary present in log:\n%s", got)
	}
}

// TestDoRequestRedactsSecretBearingBodies guards the redaction in bodyForError. doRequest's
// errors are surfaced through resp.Diagnostics.AddError, which reaches the practitioner's
// console and the Terraform log, and a diagnostic cannot be marked sensitive - so a 4xx from a
// credential endpoint that echoes the rejected password back would publish it. Every other
// endpoint must keep its body: that is the only useful detail for an API error.
func TestDoRequestRedactsSecretBearingBodies(t *testing.T) {
	const canary = "PASSWORD-CANARY-cccc3333"

	tests := []struct {
		name     string
		endpoint string
		status   int
		wantBody bool
	}{
		{"credentials create body is redacted", "create_virtual_cluster_credentials", http.StatusBadRequest, false},
		{"credentials list body is redacted", "list_virtual_cluster_credentials", http.StatusBadRequest, false},
		{"api key create body is redacted", "create_api_key", http.StatusBadRequest, false},
		{"api key list body is redacted", "list_api_keys", http.StatusBadRequest, false},
		{"credentials 401 body is redacted", "create_virtual_cluster_credentials", http.StatusUnauthorized, false},
		// Nested credentials: every cluster carries agent_keys[].key, which is a real agent key
		// secret. These three were missing from the original hand-picked list.
		{"describe cluster body is redacted", "describe_virtual_cluster", http.StatusBadRequest, false},
		{"list clusters body is redacted", "list_virtual_clusters", http.StatusBadRequest, false},
		{"create cluster body is redacted", "create_virtual_cluster", http.StatusBadRequest, false},
		{"describe cluster 401 body is redacted", "describe_virtual_cluster", http.StatusUnauthorized, false},
		// Mints an application key server-side, so its body can carry one.
		{"create workspace body is redacted", "create_workspace", http.StatusBadRequest, false},
		{"non-secret endpoint keeps the body", "describe_topic", http.StatusBadRequest, true},
		{"non-secret endpoint keeps the body on 401", "describe_topic", http.StatusUnauthorized, true},
		{"non-secret nested endpoint keeps the body", "virtual_clusters/acls/list", http.StatusBadRequest, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"rejected: ` + canary + `"}`))
			}))
			defer srv.Close()

			tok := "test-token"
			c, err := NewClient(srv.URL, &tok, "test")
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/"+tc.endpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.doRequest(req, nil); err == nil {
				t.Fatal("expected an error from a non-200 response")
			}
			// Deliberately not %v of err: on the redacted paths that would be pointless, and on
			// the non-redacted ones the canary is the thing being asserted, not a real secret.
			msg := err.Error()

			if tc.wantBody {
				if !strings.Contains(msg, canary) {
					t.Errorf("non-secret endpoint must keep its response body in the error, got: %s", msg)
				}
			} else {
				if strings.Contains(msg, canary) {
					t.Errorf("response body of %s leaked into the error, which AddError shows on the console: %s", tc.endpoint, msg)
				}
				if !strings.Contains(msg, "redacted") {
					t.Errorf("expected a placeholder in place of the redacted body, got: %s", msg)
				}
			}
			// The diagnostic stays useful whether or not the body was redacted.
			for _, want := range []string{http.MethodPost, "/" + tc.endpoint, strconv.Itoa(tc.status)} {
				if !strings.Contains(msg, want) {
					t.Errorf("error must name %q, got: %s", want, msg)
				}
			}
		})
	}
}
