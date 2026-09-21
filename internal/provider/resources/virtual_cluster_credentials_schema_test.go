package resources

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// TestPasswordWOSchemaInvariants guards the security-relevant flags on `password_wo` offline,
// with no Terraform CLI, no TF_ACC and no API key, so it runs in the `build` CI job on every PR.
//
// NB: Schema.ValidateImplementation() does NOT catch WriteOnly+Computed - that diagnostic lives
// in fwserver.AttributeValidate, reachable only through the ValidateResourceConfig RPC, so the
// flags are asserted directly here.
func TestPasswordWOSchemaInvariants(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	resp := &fwresource.SchemaResponse{}
	NewVirtualClusterCredentialsResource().Schema(ctx, fwresource.SchemaRequest{}, resp)

	wo, ok := resp.Schema.Attributes["password_wo"]
	if !ok {
		t.Fatal("password_wo missing from schema")
	}
	if !wo.IsWriteOnly() {
		t.Error("password_wo must be WriteOnly, otherwise the value is persisted to state")
	}
	if wo.IsComputed() {
		t.Error("password_wo must NOT be Computed (the framework rejects WriteOnly+Computed at ValidateResourceConfig time)")
	}
	if !wo.IsSensitive() {
		t.Error("password_wo must be Sensitive")
	}
	if !wo.IsOptional() || wo.IsRequired() {
		t.Error("password_wo must be exactly Optional")
	}
	if pm, ok := wo.(interface {
		StringPlanModifiers() []planmodifier.String
	}); ok && len(pm.StringPlanModifiers()) > 0 {
		t.Error("password_wo must have no plan modifiers: the value is always null in plan and state")
	}

	ver, ok := resp.Schema.Attributes["password_wo_version"]
	if !ok {
		t.Fatal("password_wo_version missing from schema")
	}
	pm, ok := ver.(interface {
		Int64PlanModifiers() []planmodifier.Int64
	})
	if !ok || len(pm.Int64PlanModifiers()) != 1 {
		t.Fatal("password_wo_version must keep exactly its RequiresReplace plan modifier, or rotation silently stops working")
	}
	// Assert it is RequiresReplace specifically, not merely *some* modifier: swapping in
	// UseStateForUnknown would leave the list non-empty and stop rotation forcing a replace.
	mod := pm.Int64PlanModifiers()[0]
	if got, want := mod.Description(ctx), int64planmodifier.RequiresReplace().Description(ctx); got != want {
		t.Errorf("password_wo_version plan modifier is not RequiresReplace: description %q, want %q", got, want)
	}
	// And that it behaves like one: a version bump on an existing resource must force replacement.
	priorRaw := tfsdk.State{Schema: resp.Schema}
	if priorRaw.Set(ctx, virtualClusterCredentialsModel{
		Name:              types.StringValue("ccn_test"),
		PasswordWOVersion: types.Int64Value(1),
	}).HasError() {
		t.Fatal("could not build a prior state for the plan modifier check")
	}
	modResp := &planmodifier.Int64Response{}
	mod.PlanModifyInt64(ctx, planmodifier.Int64Request{
		Path:        path.Root("password_wo_version"),
		State:       tfsdk.State{Schema: resp.Schema, Raw: priorRaw.Raw},
		StateValue:  types.Int64Value(1),
		Plan:        tfsdk.Plan{Schema: resp.Schema, Raw: priorRaw.Raw},
		PlanValue:   types.Int64Value(2),
		ConfigValue: types.Int64Value(2),
	}, modResp)
	if !modResp.RequiresReplace {
		t.Error("password_wo_version 1 -> 2 must force replacement, or rotating the write-only password silently does nothing")
	}

	pw := resp.Schema.Attributes["password"]
	if !pw.IsOptional() || !pw.IsComputed() || !pw.IsSensitive() {
		t.Error("legacy password must stay Optional+Computed+Sensitive")
	}

	// The Conflicting / RequiredTogether validators are only exercised through the
	// ValidateResourceConfig RPC, which needs a Terraform CLI. Assert their presence offline so
	// deleting them fails here rather than only in the acceptance job.
	r, ok := NewVirtualClusterCredentialsResource().(fwresource.ResourceWithConfigValidators)
	if !ok {
		t.Fatal("virtual_cluster_credentials must implement ResourceWithConfigValidators")
	}
	if n := len(r.ConfigValidators(ctx)); n != 2 {
		t.Errorf("expected 2 ConfigValidators (Conflicting, RequiredTogether), got %d", n)
	}
}
