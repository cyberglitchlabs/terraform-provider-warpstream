package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
)

var ErrNotFound = errors.New("resource not found")

// HostURL - Default Warpstream URL.
const HostURL string = "https://api.prod.us-east-1.warpstream.com/api/v1"

// devVersion is used in the User-Agent for local builds and tests.
const devVersion string = "dev"

// Client.
type Client struct {
	HostURL    string
	HTTPClient *retryablehttp.Client
	Token      string
	UserAgent  string
	aclsCache  aclsCache
}

// NewClient.
func NewClient(host string, token *string, version string) (*Client, error) {
	if version == "" {
		version = "unset" // should never happen
	}
	retryClient := retryablehttp.NewClient()
	retryClient.RetryMax = 5
	retryClient.ErrorHandler = func(resp *http.Response, err error, numTries int) (*http.Response, error) {
		var (
			method string
			url    string
		)
		if resp != nil && resp.Request != nil {
			method = resp.Request.Method
			url = resp.Request.URL.String()
		}
		if err == nil {
			err = fmt.Errorf("%s %s giving up after %d attempt(s)", method, url, numTries)
		} else {
			err = fmt.Errorf("%s %s giving up after %d attempt(s): %w", method, url, numTries, err)
		}
		return resp, err
	}
	retryClient.HTTPClient.Timeout = 30 * time.Second
	retryClient.CheckRetry = checkRetryPolicy
	c := Client{
		HTTPClient: retryClient,
		// Default Warpstream URL
		HostURL:   HostURL,
		UserAgent: fmt.Sprintf("terraform-provider-warpstream/%s", version),
	}

	if host != "" {
		c.HostURL = host
	}

	// If token not provided, return empty client
	if token == nil {
		return &c, nil
	}

	c.Token = *token
	return &c, nil
}

// checkRetryPolicy extends the default retry policy to also retry on HTTP 499
// (client-side cancellation). The WarpStream API returns 499 with
// "context_canceled" when the server detects the client connection was dropped
// before the response could be sent. This is transient and safe to retry.
func checkRetryPolicy(ctx context.Context, resp *http.Response, err error) (bool, error) {
	shouldRetry, checkErr := retryablehttp.DefaultRetryPolicy(ctx, resp, err)
	if shouldRetry {
		return true, checkErr
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if resp != nil && resp.StatusCode == 499 {
		return true, nil
	}
	return false, checkErr
}

// secretBearingEndpoints lists every endpoint whose response can contain a credential -
// directly OR inside a nested object. The rule is the response *shape*, not the endpoint's
// name: if any field reachable from the response type holds a secret (`password` on a
// service account, `key` on an API key or agent key), the endpoint belongs here.
//
// This list was originally four hand-picked names and was already wrong: every virtual
// cluster carries `agent_keys[]`, and each of those has a `key` holding a real agent key
// secret, so describe_virtual_cluster / list_virtual_clusters / create_virtual_cluster all
// return plaintext credentials one level down. Nesting is the failure mode - follow the
// types, do not eyeball the names.
//
// Also included are endpoints that create a credential as a side effect and whose response
// shape can therefore carry one even though this provider's struct does not model it
// (create_workspace mints an application key unless the request suppresses it). The raw body
// is what lands in the error, not the parsed struct, so over-inclusion is the safe default:
// a redacted body costs some debugging detail, a leaked one is a credential disclosure.
//
// TestSecretBearingEndpointsCoversEveryResponseType fails loudly if a new endpoint appears,
// or an existing response type grows a secret-bearing field, without this list being updated.
//
// Two notes for whoever extends this provider. The documented create-a-multi-region-cluster
// endpoint returns the same `agent_key.key` shape as create_virtual_cluster and belongs here
// the moment it is implemented. And the published example response for
// list_virtual_cluster_credentials omits `password` even though the endpoint returns it - the
// API reference publishes illustrative examples, not schemas, so do not drop an entry from
// this list on the strength of an example that does not show the secret.
var secretBearingEndpoints = map[string]bool{
	"create_virtual_cluster_credentials": true,
	"list_virtual_cluster_credentials":   true,
	"create_api_key":                     true,
	"list_api_keys":                      true,
	"describe_virtual_cluster":           true, // virtual_cluster.agent_keys[].key
	"list_virtual_clusters":              true, // virtual_clusters[].agent_keys[].key
	"create_virtual_cluster":             true, // agent_key.key
	"create_workspace":                   true, // mints an application key server-side
}

// bodyForError returns the response body to embed in an error, or a placeholder when the
// endpoint can return a credential in it. Errors from doRequest are surfaced through
// resp.Diagnostics.AddError, which reaches the practitioner's console and the Terraform log,
// and a diagnostic cannot be marked sensitive. Every other endpoint keeps the full body: it
// is the only useful detail for an API error.
func bodyForError(urlPath string, body []byte) string {
	if secretBearingEndpoints[urlPath[strings.LastIndex(urlPath, "/")+1:]] {
		return "<redacted: this endpoint's response body can contain credentials>"
	}
	return string(body)
}

func (c *Client) doRequest(req *http.Request, authToken *string) ([]byte, error) {
	// Method and path only. Go's stdlib log goes to this plugin's stderr, which go-plugin
	// forwards into Terraform's own log stream at TF_LOG=debug. Request bodies carry
	// `imported_password`, response bodies carry passwords and API key secrets, and a request
	// dump would additionally emit every header, including `warpstream-api-key`.
	log.Printf("%s %s\n", req.Method, req.URL.Path)

	token := c.Token

	if authToken != nil {
		token = *authToken
	}

	req.Header.Set("warpstream-api-key", token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)

	retryReq, err := retryablehttp.FromRequest(req)
	if err != nil {
		return nil, err
	}

	res, err := c.HTTPClient.Do(retryReq)
	if err != nil {
		if res != nil {
			defer res.Body.Close()
			body, readErr := io.ReadAll(res.Body)
			if readErr == nil {
				return nil, fmt.Errorf("%w: %s %s: status: %d, body: %s",
					err, req.Method, req.URL.Path, res.StatusCode, bodyForError(req.URL.Path, body))
			}
		}
		return nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	// Status line only, not the body - see the comment at the top of doRequest. The failure
	// paths below surface the body in the returned error (redacted for the endpoints that can
	// return a credential), so the body was only ever logged on success.
	log.Printf("%d %s %s\n", res.StatusCode, req.Method, req.URL.Path)

	if res.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}

	if res.StatusCode == http.StatusUnauthorized {
		errMsg := fmt.Sprintf("%s %s: status: 401, body: %s",
			req.Method, req.URL.Path, bodyForError(req.URL.Path, body))
		if strings.Contains(string(body), "invalid_api_key") {
			errMsg = fmt.Sprintf("%s\n\n Did you pass an authentication token to the provider?", errMsg)
		}
		return nil, errors.New(errMsg)
	}

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: status: %d, body: %s",
			req.Method, req.URL.Path, res.StatusCode, bodyForError(req.URL.Path, body))
	}

	if strings.Contains(string(body), "internal server error") {
		return nil, fmt.Errorf("status: 500, body: internal server error")
	}

	return body, err
}

func NewClientDefault() (*Client, error) {
	token := os.Getenv("WARPSTREAM_API_KEY")
	host := os.Getenv("WARPSTREAM_API_URL")

	return NewClient(host, &token, devVersion)
}
