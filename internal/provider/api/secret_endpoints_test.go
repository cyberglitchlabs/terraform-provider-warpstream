package api

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// This file is the self-defending half of the bodyForError redaction in client.go. The
// original secretBearingEndpoints list was four endpoint names picked by hand, and it was
// already wrong: list_virtual_clusters returns agent key secrets one level down, inside
// virtual_clusters[].agent_keys[].key. Curated lists drift. These tests derive the endpoint
// set from the source and the secret-bearing set from the response types by reflection, so
// the next endpoint or the next `password`/`key` field cannot land silently.

// secretJSONFields are the JSON field names that hold a credential. Matched exactly against
// the json tag (falling back to the lowercased Go field name), never as a substring:
// AccessGrant.ManagedGrantKey is json:"managed_grant_name" and is not a secret.
var secretJSONFields = map[string]bool{
	"password":          true,
	"imported_password": true,
	"key":               true,
	"secret":            true,
	"token":             true,
	"private_key":       true,
}

// endpointResponses maps every endpoint the provider calls to the response type it
// unmarshals, or nil when it models no response body (an empty `{}`, or a body that is only
// checked for equality with `{}`). A nil entry is still an assertion: it says "this endpoint's
// body carries nothing", and it is what makes an unlisted new endpoint a test failure rather
// than a silent gap.
//
// Keys are the full path under the API base, as written in the source.
var endpointResponses = map[string]any{
	// ACLs.
	"virtual_clusters/acls/create": nil,
	"virtual_clusters/acls/list":   ACLListResponse{},
	"virtual_clusters/acls/delete": ACLDeleteResponse{},

	// API keys - APIKey.Key is the secret itself.
	"create_api_key": APIKey{},
	"delete_api_key": nil,
	"list_api_keys":  APIKeyListResponse{},

	// Client metrics subscriptions.
	"list_client_metrics_subscriptions":    ClientMetricsSubscriptionListResponse{},
	"describe_client_metrics_subscription": ClientMetricsSubscriptionDescribeResponse{},
	"update_client_metrics_subscriptions":  nil,
	"delete_client_metrics_subscriptions":  nil,

	// Events state.
	"get_events_state":    EventsStateDescribeResponse{},
	"update_events_state": nil,

	// Pipelines. configuration_yaml is practitioner-authored config, stored unencrypted in
	// state and not marked sensitive by this provider's own schema, so it is not treated as a
	// credential here - and a YAML validation error body is the only useful debugging signal
	// these endpoints produce. Revisit if pipeline configs ever hold provider-managed secrets.
	"create_pipeline":               HTTPCreatePipelineResponse{},
	"list_pipelines":                HTTPListPipelinesResponse{},
	"create_pipeline_configuration": HTTPCreatePipelineConfigurationResponse{},
	"change_pipeline_state":         HTTPChangePipelineStateResponse{},
	"describe_pipeline":             HTTPDescribePipelineResponse{},
	"delete_pipeline":               HTTPDeletePipelineResponse{},

	// SSO. signing_certificate is a public certificate, not a private key.
	"create_sso_configuration": nil,
	"delete_sso_configuration": nil,
	"update_sso_configuration": nil,
	"get_sso_configuration":    SSOConfigurationGetResponseRequest{},

	// Tags.
	"describe_virtual_cluster_tags": TagsDescribeResponse{},
	"update_virtual_cluster_tags":   nil,

	// Topics.
	"create_topic":   nil,
	"describe_topic": TopicDescribeResponse{},
	"update_topic":   nil,
	"delete_topic":   nil,

	// User roles. AccessGrant carries no secret.
	"create_user_role": nil,
	"update_user_role": nil,
	"delete_user_role": nil,
	"list_user_roles":  UserRoleListResponse{},

	// Virtual cluster configuration.
	"describe_virtual_cluster_configuration": ConfigurationDescribeResponse{},
	"update_virtual_cluster_configuration":   nil,

	// Virtual cluster credentials - VirtualClusterCredentials.Password.
	"create_virtual_cluster_credentials": CredentialsCreateResponse{},
	"delete_virtual_cluster_credentials": nil,
	"list_virtual_cluster_credentials":   CredentialsListResponse{},

	// Virtual clusters - every cluster carries agent_keys[].key.
	"describe_virtual_cluster":    VirtualClusterDescribeResponse{},
	"create_virtual_cluster":      VirtualClusterCreateResponse{},
	"list_virtual_clusters":       VirtualClusterListResponse{},
	"rename_virtual_cluster":      nil,
	"delete_virtual_cluster":      nil,
	"update_virtual_cluster_tier": nil,

	// Workload identity federation - issuer/audience/claim config, no secret material.
	"create_workload_identity_federation": WorkloadIdentityFederation{},
	"list_workload_identity_federations":  listWorkloadIdentityFederationsResponse{},
	"delete_workload_identity_federation": nil,

	// Workspaces. create_workspace mints an application key server-side unless the request
	// suppresses it, so its body can carry one even though the provider models only the id.
	"create_workspace": nil,
	"delete_workspace": nil,
	"list_workspaces":  WorkspaceListResponse{},
	"rename_workspace": nil,
}

// judgementCalls are endpoints kept in secretBearingEndpoints for a reason reflection cannot
// see: the response *shape* can carry a credential even though this provider's struct does
// not model one. Listed here only so the "stale entry" check below does not flag them.
var judgementCalls = map[string]string{
	"create_workspace": "mints an application key server-side; the raw body, not our struct, lands in the error",
}

var (
	sprintfEndpointRe = regexp.MustCompile(`fmt\.Sprintf\("%s/([a-z0-9_/]+)", c\.HostURL\)`)
	// The URL argument of the one generic helper (doJSONHTTP), not its error message, which
	// mentions the same expression.
	genericHelperRe = regexp.MustCompile(`c\.HostURL\+"/"\+path,\s+bytes\.NewReader`)
	doJSONPathRe    = regexp.MustCompile(`doJSONHTTP\(\s*ctx,\s*req,\s*"([a-z0-9_]+)"`)
	doJSONCallRe    = regexp.MustCompile(`\.doJSONHTTP\(`)
	newRequestRe    = regexp.MustCompile(`http\.NewRequest(?:WithContext)?\(`)
)

// discoverEndpoints reads this package's non-test sources and returns every endpoint path the
// provider requests. It also proves the scan is complete: every http.NewRequest call site must
// be accounted for by a recognised URL-construction form, so an endpoint built some new way
// fails here instead of quietly escaping the audit.
func discoverEndpoints(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	var (
		endpoints                   []string
		sprintfSites, helperSites   int
		doJSONCalls, doJSONLiterals int
		newRequestSites             int
	)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		srcB, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(srcB)

		for _, m := range sprintfEndpointRe.FindAllStringSubmatch(src, -1) {
			endpoints = append(endpoints, m[1])
			sprintfSites++
		}
		for _, m := range doJSONPathRe.FindAllStringSubmatch(src, -1) {
			endpoints = append(endpoints, m[1])
			doJSONLiterals++
		}
		helperSites += len(genericHelperRe.FindAllString(src, -1))
		doJSONCalls += len(doJSONCallRe.FindAllString(src, -1))
		newRequestSites += len(newRequestRe.FindAllString(src, -1))
	}

	// Each http.NewRequest site is either a per-endpoint fmt.Sprintf URL or the one generic
	// c.HostURL+"/"+path helper in pipeline.go.
	if got, want := sprintfSites+helperSites, newRequestSites; got != want {
		t.Fatalf(`ENDPOINT AUDIT IS INCOMPLETE: %d recognised URL constructions for %d http.NewRequest call sites.

An HTTP request is being built with a URL form discoverEndpoints does not recognise, so its
endpoint is missing from this audit and bodyForError (client.go) may be leaking its response
body into a practitioner-visible diagnostic.

Fix discoverEndpoints to recognise the new form, then re-check secretBearingEndpoints.`,
			got, want)
	}
	if doJSONCalls != doJSONLiterals {
		t.Fatalf(`ENDPOINT AUDIT IS INCOMPLETE: %d doJSONHTTP call sites but only %d string-literal paths.

A doJSONHTTP caller is passing a non-literal path, so its endpoint cannot be discovered here.
Pass the endpoint as a string literal, or teach discoverEndpoints how to resolve it - then
re-check secretBearingEndpoints in client.go.`, doJSONCalls, doJSONLiterals)
	}

	return endpoints
}

// TestEndpointInventoryIsComplete keeps endpointResponses in step with the source. A new
// endpoint fails here, which is the prompt to decide whether its response can carry a secret.
func TestEndpointInventoryIsComplete(t *testing.T) {
	t.Parallel()

	found := map[string]bool{}
	var unlisted []string
	for _, e := range discoverEndpoints(t) {
		if found[e] {
			continue
		}
		found[e] = true
		if _, ok := endpointResponses[e]; !ok {
			unlisted = append(unlisted, e)
		}
	}

	if len(unlisted) > 0 {
		sort.Strings(unlisted)
		t.Errorf(`NEW ENDPOINT(S) NOT AUDITED FOR CREDENTIAL LEAKS: %v

doRequest embeds the response body in the errors it returns, and callers surface those through
resp.Diagnostics.AddError - which reaches the practitioner's console AND the Terraform log, and
cannot be marked sensitive. Every endpoint therefore has to be judged once.

Add each endpoint above to endpointResponses in this file, mapped to the struct it unmarshals
(or nil if it models no response body). If any field reachable from that struct - including
through nested structs, slices and maps - is a credential, also add the endpoint to
secretBearingEndpoints in client.go. When in doubt, add it: a redacted body costs some
debugging detail, a leaked body is a credential disclosure.`, unlisted)
	}

	var stale []string
	for e := range endpointResponses {
		if !found[e] {
			stale = append(stale, e)
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		t.Errorf("endpointResponses lists endpoint(s) the provider no longer calls: %v\nRemove them here and from secretBearingEndpoints in client.go.", stale)
	}
}

// TestSecretBearingEndpointsCoversEveryResponseType reflects over each endpoint's response
// type, transitively, and requires every endpoint that can return a credential to be redacted
// by bodyForError. This is the check the hand-written list failed.
func TestSecretBearingEndpointsCoversEveryResponseType(t *testing.T) {
	t.Parallel()

	var missing []string
	for endpoint, resp := range endpointResponses {
		if resp == nil {
			continue
		}
		path, found := findSecretField(reflect.TypeOf(resp), nil, map[reflect.Type]bool{})
		if !found {
			continue
		}
		if !secretBearingEndpoints[lastSegment(endpoint)] {
			missing = append(missing, fmt.Sprintf("%s -> %s", endpoint, path))
		}
	}

	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf(`ENDPOINT(S) RETURN A CREDENTIAL BUT THEIR ERROR BODY IS NOT REDACTED:

  %s

Each line is endpoint -> the path through its response type that reaches a credential field
(%v). doRequest embeds the raw response body in the errors it returns, and callers surface
those through resp.Diagnostics.AddError, which reaches the practitioner's console and the
Terraform log and cannot be marked sensitive. A 4xx from one of these endpoints would print
the credential.

FIX: add each endpoint's last path segment to secretBearingEndpoints in client.go, with a
trailing comment naming the field path, and add a case to the table in
TestDoRequestRedactsSecretBearingBodies.`, strings.Join(missing, "\n  "), sortedKeys(secretJSONFields))
	}

	// A stale entry is not a leak, but it costs debugging detail on an endpoint that never
	// needed redacting - and usually means a typo that redacts nothing at all.
	byLastSegment := map[string]string{}
	for endpoint := range endpointResponses {
		byLastSegment[lastSegment(endpoint)] = endpoint
	}
	for listed := range secretBearingEndpoints {
		endpoint, known := byLastSegment[listed]
		if !known {
			t.Errorf("secretBearingEndpoints has %q, which is not an endpoint this provider calls - a typo here redacts nothing. Remove it or fix the spelling.", listed)
			continue
		}
		if _, deliberate := judgementCalls[endpoint]; deliberate {
			continue
		}
		resp := endpointResponses[endpoint]
		if resp == nil {
			t.Errorf("secretBearingEndpoints has %q but endpointResponses says it models no response body. If it can still return a credential, document why in judgementCalls; otherwise drop it from the list.", listed)
			continue
		}
		if _, found := findSecretField(reflect.TypeOf(resp), nil, map[reflect.Type]bool{}); !found {
			t.Errorf("secretBearingEndpoints has %q but no credential field is reachable from %T. If it can still return one, document why in judgementCalls; otherwise drop it so its error bodies stay useful.", listed, resp)
		}
	}

	// bodyForError keys on the last path segment, so two endpoints must never share one:
	// virtual_clusters/acls/create reduces to "create".
	seen := map[string]string{}
	for endpoint := range endpointResponses {
		seg := lastSegment(endpoint)
		if other, dup := seen[seg]; dup {
			t.Errorf(`ENDPOINTS %q AND %q BOTH REDUCE TO %q.

bodyForError in client.go looks up secretBearingEndpoints by the last path segment, so these
two endpoints cannot be distinguished: redacting one redacts both, and listing one silently
redacts the other. Key the allow-list on the full path instead.`, endpoint, other, seg)
		}
		seen[seg] = endpoint
	}
}

func lastSegment(endpoint string) string {
	return endpoint[strings.LastIndex(endpoint, "/")+1:]
}

// findSecretField walks t looking for a field whose JSON name is a credential, following
// pointers, slices, arrays, maps and nested structs. It returns a readable path to the first
// one found, so the failure message points at the actual field rather than the endpoint.
func findSecretField(t reflect.Type, prefix []string, seen map[reflect.Type]bool) (string, bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return "", false
	}
	seen[t] = true
	defer delete(seen, t)

	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.ToLower(f.Name)
		if tag, ok := f.Tag.Lookup("json"); ok {
			if n := strings.Split(tag, ",")[0]; n != "" && n != "-" {
				name = n
			}
		}
		path := append(append([]string{}, prefix...), name)
		if secretJSONFields[name] {
			return strings.Join(path, "."), true
		}
		if p, found := findSecretField(f.Type, path, seen); found {
			return p, true
		}
	}
	return "", false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
