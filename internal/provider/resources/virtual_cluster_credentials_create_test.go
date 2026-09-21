package resources

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stretchr/testify/require"
	"github.com/warpstreamlabs/terraform-provider-warpstream/internal/provider/api"
)

type credsCreateSpy struct {
	mu      sync.Mutex
	body    api.CredentialsCreateRequest
	creates int
}

func newCredsCreateServer(spy *credsCreateSpy) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/describe_virtual_cluster":
			_ = json.NewEncoder(w).Encode(api.VirtualClusterDescribeResponse{
				VirtualCluster: api.VirtualCluster{ID: "vci_test", Name: "vcn_test"},
			})
		case "/create_virtual_cluster_credentials":
			raw, _ := io.ReadAll(r.Body)
			spy.mu.Lock()
			spy.creates++
			_ = json.Unmarshal(raw, &spy.body)
			// Mirror the real API: it echoes an imported password back in the response, and
			// generates one only when none was sent.
			password := "SERVER-GENERATED"
			if spy.body.ImportedPassword != nil {
				password = *spy.body.ImportedPassword
			}
			spy.mu.Unlock()
			_ = json.NewEncoder(w).Encode(api.CredentialsCreateResponse{
				ID: "ccid_test", UserName: "ccu_test", Password: password,
			})
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
}

// TestVirtualClusterCredentialsCreateSendsPassword proves the supplied password actually reaches
// the API on both credential paths. Without it the whole suite stays green if Create ignored
// `password_wo` and let WarpStream generate a password: the practitioner believes they imported
// a known secret, every client using it is locked out, and Terraform reports success.
func TestVirtualClusterCredentialsCreateSendsPassword(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	var schemaResp fwresource.SchemaResponse
	NewVirtualClusterCredentialsResource().Schema(ctx, fwresource.SchemaRequest{}, &schemaResp)
	require.False(t, schemaResp.Diagnostics.HasError())
	s := schemaResp.Schema

	base := virtualClusterCredentialsModel{
		Name:             types.StringValue("ccn_test"),
		VirtualClusterID: types.StringValue("vci_test"),
		ClusterSuperuser: types.BoolValue(false),
		ReadOnly:         types.BoolValue(false),
		ID:               types.StringUnknown(),
		UserName:         types.StringUnknown(),
		CreatedAt:        types.StringUnknown(),
	}

	tests := []struct {
		name        string
		cfgPassword types.String
		cfgWO       types.String
		cfgVersion  types.Int64
		wantSent    *string
		wantState   types.String
	}{
		{
			name:        "write-only path sends password_wo and keeps it out of state",
			cfgPassword: types.StringNull(),
			cfgWO:       types.StringValue("WO-CANARY"),
			cfgVersion:  types.Int64Value(1),
			wantSent:    stringPtr("WO-CANARY"),
			wantState:   types.StringNull(),
		},
		{
			name:        "legacy path sends password and persists it",
			cfgPassword: types.StringValue("LEGACY-CANARY"),
			cfgWO:       types.StringNull(),
			cfgVersion:  types.Int64Null(),
			wantSent:    stringPtr("LEGACY-CANARY"),
			wantState:   types.StringValue("LEGACY-CANARY"),
		},
		{
			name:        "neither set sends nothing and persists the generated password",
			cfgPassword: types.StringNull(),
			cfgWO:       types.StringNull(),
			cfgVersion:  types.Int64Null(),
			wantSent:    nil,
			wantState:   types.StringValue("SERVER-GENERATED"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			spy := &credsCreateSpy{}
			srv := newCredsCreateServer(spy)
			t.Cleanup(srv.Close)
			token := "test-token"
			client, err := api.NewClient(srv.URL, &token, "test")
			require.NoError(t, err)
			r := &virtualClusterCredentialsResource{client: client}

			cfgModel := base
			cfgModel.ID = types.StringNull()
			cfgModel.UserName = types.StringNull()
			cfgModel.CreatedAt = types.StringNull()
			cfgModel.Password = tc.cfgPassword
			cfgModel.PasswordWO = tc.cfgWO
			cfgModel.PasswordWOVersion = tc.cfgVersion

			// The framework nullifies write-only attributes in the plan and marks an unset
			// Computed `password` unknown. Create relies on that asymmetry, so reproduce it.
			planModel := base
			if tc.cfgPassword.IsNull() {
				planModel.Password = types.StringUnknown()
			} else {
				planModel.Password = tc.cfgPassword
			}
			planModel.PasswordWO = types.StringNull()
			planModel.PasswordWOVersion = tc.cfgVersion

			// tfsdk.Config has no Set(); build the raw value via a State and reuse it.
			cfgHolder := tfsdk.State{Schema: s}
			require.False(t, cfgHolder.Set(ctx, cfgModel).HasError())
			cfg := tfsdk.Config{Schema: s, Raw: cfgHolder.Raw}
			plan := tfsdk.Plan{Schema: s}
			require.False(t, plan.Set(ctx, planModel).HasError())

			resp := &fwresource.CreateResponse{
				State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
			}
			r.Create(ctx, fwresource.CreateRequest{Config: cfg, Plan: plan}, resp)
			require.False(t, resp.Diagnostics.HasError(), resp.Diagnostics.Errors())

			spy.mu.Lock()
			sent := spy.body.ImportedPassword
			spy.mu.Unlock()
			if tc.wantSent == nil {
				require.Nil(t, sent, "imported_password must be omitted")
			} else {
				require.NotNil(t, sent, "imported_password missing from the create request")
				require.Equal(t, *tc.wantSent, *sent)
			}

			var got types.String
			require.False(t, resp.State.GetAttribute(ctx, path.Root("password"), &got).HasError())
			require.Equal(t, tc.wantState, got)
		})
	}
}

func stringPtr(s string) *string { return &s }

// TestVirtualClusterCredentialsCreateGuards covers the three defence-in-depth guards in Create.
// None of them is reachable from an acceptance test: ConfigValidators (or core's apply-walk
// re-validation) rejects these configs first, and the both-set case emits the same
// "Invalid Attribute Combination" summary from both places, so an acceptance test could not tell
// which one fired. This harness constructs the request directly, bypassing validators entirely.
func TestVirtualClusterCredentialsCreateGuards(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	var schemaResp fwresource.SchemaResponse
	NewVirtualClusterCredentialsResource().Schema(ctx, fwresource.SchemaRequest{}, &schemaResp)
	require.False(t, schemaResp.Diagnostics.HasError())
	s := schemaResp.Schema

	tests := []struct {
		name        string
		cfgPassword types.String
		cfgWO       types.String
		cfgVersion  types.Int64
		planUnknown bool // plan `password` unknown (i.e. config `password` is null)
		wantSummary string
	}{
		{
			name:        "unknown password_wo is refused instead of sending an empty password",
			cfgPassword: types.StringNull(),
			cfgWO:       types.StringUnknown(),
			cfgVersion:  types.Int64Value(1),
			planUnknown: true,
			wantSummary: "Unresolved Write-Only Password",
		},
		{
			name:        "password and password_wo both set is refused",
			cfgPassword: types.StringValue("LEGACY-CANARY"),
			cfgWO:       types.StringValue("WO-CANARY"),
			cfgVersion:  types.Int64Value(1),
			wantSummary: "Invalid Attribute Combination",
		},
		{
			name:        "password_wo without a version is refused",
			cfgPassword: types.StringNull(),
			cfgWO:       types.StringValue("WO-CANARY"),
			cfgVersion:  types.Int64Null(),
			planUnknown: true,
			wantSummary: "Missing Write-Only Password Version",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			spy := &credsCreateSpy{}
			srv := newCredsCreateServer(spy)
			t.Cleanup(srv.Close)
			token := "test-token"
			client, err := api.NewClient(srv.URL, &token, "test")
			require.NoError(t, err)
			r := &virtualClusterCredentialsResource{client: client}

			cfgModel := virtualClusterCredentialsModel{
				Name:              types.StringValue("ccn_test"),
				VirtualClusterID:  types.StringValue("vci_test"),
				ClusterSuperuser:  types.BoolValue(false),
				ReadOnly:          types.BoolValue(false),
				ID:                types.StringNull(),
				UserName:          types.StringNull(),
				CreatedAt:         types.StringNull(),
				Password:          tc.cfgPassword,
				PasswordWO:        tc.cfgWO,
				PasswordWOVersion: tc.cfgVersion,
			}

			// The framework nullifies write-only attributes in the plan; reproduce that.
			planModel := cfgModel
			planModel.ID = types.StringUnknown()
			planModel.UserName = types.StringUnknown()
			planModel.CreatedAt = types.StringUnknown()
			planModel.PasswordWO = types.StringNull()
			if tc.planUnknown {
				planModel.Password = types.StringUnknown()
			}

			cfgHolder := tfsdk.State{Schema: s}
			require.False(t, cfgHolder.Set(ctx, cfgModel).HasError())
			cfg := tfsdk.Config{Schema: s, Raw: cfgHolder.Raw}
			plan := tfsdk.Plan{Schema: s}
			require.False(t, plan.Set(ctx, planModel).HasError())

			resp := &fwresource.CreateResponse{
				State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
			}
			r.Create(ctx, fwresource.CreateRequest{Config: cfg, Plan: plan}, resp)

			require.True(t, resp.Diagnostics.HasError(),
				"Create must refuse this config; without the guard it creates credentials with a password nobody asked for")
			summaries := make([]string, 0, resp.Diagnostics.ErrorsCount())
			for _, d := range resp.Diagnostics.Errors() {
				summaries = append(summaries, d.Summary())
			}
			require.Contains(t, summaries, tc.wantSummary)

			spy.mu.Lock()
			creates := spy.creates
			spy.mu.Unlock()
			require.Zero(t, creates, "no credentials may be created when Create refuses the config")
		})
	}
}

// TestVirtualClusterCredentialsUpdateFailsLoudly pins the invariant Update depends on. Update is
// unreachable only while every configurable attribute carries RequiresReplace (`password_wo` is
// exempt: write-only, so null in both plan and state, so it can never diff). If someone adds a
// non-replacing attribute, Terraform will call Update - and an empty body would silently ignore
// the change instead of saying so.
func TestVirtualClusterCredentialsUpdateFailsLoudly(t *testing.T) {
	t.Parallel()

	resp := &fwresource.UpdateResponse{}
	(&virtualClusterCredentialsResource{}).Update(context.Background(), fwresource.UpdateRequest{}, resp)
	require.True(t, resp.Diagnostics.HasError(),
		"Update must report an error rather than silently no-op'ing when it is reached")
}
