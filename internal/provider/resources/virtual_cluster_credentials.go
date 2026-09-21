package resources

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/warpstreamlabs/terraform-provider-warpstream/internal/provider/api"
	"github.com/warpstreamlabs/terraform-provider-warpstream/internal/provider/utils"
)

// Ensure the implementation satisfies the expected interfaces.
var (
	_ resource.Resource                     = &virtualClusterCredentialsResource{}
	_ resource.ResourceWithConfigure        = &virtualClusterCredentialsResource{}
	_ resource.ResourceWithConfigValidators = &virtualClusterCredentialsResource{}
)

// NewVirtualClusterCredentialsResource is a helper function to simplify the provider implementation.
func NewVirtualClusterCredentialsResource() resource.Resource {
	return &virtualClusterCredentialsResource{}
}

// virtualClusterCredentialsResource is the resource implementation.
type virtualClusterCredentialsResource struct {
	client *api.Client
}

// virtualClusterCredentialsModel maps credentials schema data.
type virtualClusterCredentialsModel struct {
	ID                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	UserName            types.String `tfsdk:"username"`
	Password            types.String `tfsdk:"password"`
	PasswordWO          types.String `tfsdk:"password_wo"`
	PasswordWOVersion   types.Int64  `tfsdk:"password_wo_version"`
	CreatedAt           types.String `tfsdk:"created_at"`
	AgentPoolID         types.String `tfsdk:"agent_pool"` // Ignored by the backend, deprecated here.
	VirtualClusterID    types.String `tfsdk:"virtual_cluster_id"`
	VirtualClusterIDOld types.String `tfsdk:"virtual_cluster"`
	ClusterSuperuser    types.Bool   `tfsdk:"cluster_superuser"`
	ReadOnly            types.Bool   `tfsdk:"read_only"`
}

// Configure adds the provider configured client to the data source.
func (r *virtualClusterCredentialsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(*api.Client)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *api.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = client
}

// Metadata returns the resource type name.
func (r *virtualClusterCredentialsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_virtual_cluster_credentials"
}

// Schema defines the schema for the resource.
func (r *virtualClusterCredentialsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: `
This resource allows you to create and delete virtual cluster credentials.

The WarpStream provider must be authenticated with an application key to consume this resource.
`,
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Virtual Cluster Credentials ID.",
				Computed:    true,
			},
			"name": schema.StringAttribute{
				Description: "Virtual Cluster Credentials Name.",
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{utils.StartsWith("ccn_")},
			},
			"agent_pool": schema.StringAttribute{
				Description:        "Deprecated.",
				DeprecationMessage: "This field is deprecated and will be ignored. It can be safely removed from your configuration.",
				Optional:           true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"virtual_cluster": schema.StringAttribute{
				Description:        "Virtual Cluster ID. Deprecated in favor of `virtual_cluster_id`.",
				DeprecationMessage: "Use `virtual_cluster_id` instead.",
				Optional:           true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"virtual_cluster_id": schema.StringAttribute{
				Description: "Virtual Cluster ID. Required unless `virtual_cluster` is set.",
				Optional:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(
						// The ExactlyOneOf docstring suggest that "virtual_cluster_id" is implicitly included in
						// this array of expressions. In practice we see that the resulting error message reports
						// just the expressions that are passed to this array explicitly. So we include both.
						path.MatchRoot("virtual_cluster"), path.MatchRoot("virtual_cluster_id"),
					),
				},
			},
			"created_at": schema.StringAttribute{
				Description: "Virtual Cluster Credentials Creation Timestamp.",
				Computed:    true,
			},
			"username": schema.StringAttribute{
				Description: "Username.",
				Computed:    true,
			},
			"password": schema.StringAttribute{
				Description: "Generated password from credential creation. If terraform importing, " +
					"or if `password_wo` was used, this value will be unset. " +
					"Prefer the write-only `password_wo` argument: this attribute is persisted to " +
					"Terraform state in plaintext. Deleting this argument from your configuration " +
					"does not remove the value from state: the attribute is Optional and Computed, " +
					"so Terraform keeps the prior value and the plan is empty. To get the plaintext " +
					"out of state, migrate to `password_wo` (which replaces the credentials) or " +
					"taint the resource.",
				Computed:  true,
				Sensitive: true,
				Optional:  true,
				PlanModifiers: []planmodifier.String{
					// Carries a null state value forward instead of leaving the plan unknown
					// (see 3fe77b9), which `password` now stores on the `password_wo` path.
					// Plan clarity only: it drops a spurious second "forces replacement"
					// reason on `password` during a rotation. It does not prevent drift here -
					// every plan that could go unknown on this resource is already a replace,
					// whose create half re-plans against a null prior state where both this
					// modifier and the stock one bail. Do not drop it as "unnecessary": it
					// becomes load-bearing the moment a non-replacing attribute is added.
					useStateForUnknownIncludingNull(),
					stringplanmodifier.RequiresReplace(),
				},
			},
			"password_wo": schema.StringAttribute{
				Description: "Write-only password to assign to the new credentials, instead of letting " +
					"WarpStream generate a random one. Unlike `password`, this value is never written " +
					"to Terraform state. Requires Terraform 1.11 or later. Conflicts with `password`. " +
					"Must be set together with `password_wo_version`; increment that counter to rotate. " +
					"Assign this from an `ephemeral = true` variable or an ephemeral resource: a merely " +
					"`sensitive` variable is still recorded in a saved plan file. Note that " +
					"Terraform's `TF_LOG_SDK_PROTO_DATA_DIR` debug mode records the apply-time " +
					"configuration, including write-only values, to files on disk in plaintext.",
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				// Computed is rejected by the framework on a write-only attribute.
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"password_wo_version": schema.Int64Attribute{
				Description: "Version counter for `password_wo`. Increment it to rotate the password. " +
					"Must be set together with `password_wo`. WarpStream credentials cannot be updated " +
					"in place, so rotating replaces them and issues a new username: any client still " +
					"using the old credentials is locked out. Adding the pair to existing or imported " +
					"credentials replaces them for the same reason. Removing the pair replaces them " +
					"too, and downgrades the credentials back to a WarpStream-generated password " +
					"that IS persisted to state in plaintext.",
				Optional: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
			},
			"cluster_superuser": schema.BoolAttribute{
				Description: "Whether the user is cluster superuser. If `true`, the credentials will be created with superuser privileges which enables ACL management via the Kafka Admin APIs. If `false`, and cluster ACLs are enabled, and no `ALLOW` ACLs are set, then these credentials will not be able to access the cluster.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"read_only": schema.BoolAttribute{
				Description: "Whether the credentials are restricted to read-only operations. If `true`, any write or admin operation will be rejected. Only supported for Schema Registry clusters. Cannot be combined with `cluster_superuser = true`.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
		},
	}
}

// ConfigValidators enforces the relationship between `password`, `password_wo` and
// `password_wo_version`.
func (r *virtualClusterCredentialsResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		// One secret source, not two.
		resourcevalidator.Conflicting(
			path.MatchRoot("password"),
			path.MatchRoot("password_wo"),
		),
		// password_wo without a version has no rotation path; a version without password_wo
		// only forces pointless replaces.
		resourcevalidator.RequiredTogether(
			path.MatchRoot("password_wo"),
			path.MatchRoot("password_wo_version"),
		),
	}
}

// Create a new resource.
func (r *virtualClusterCredentialsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	// Retrieve values from plan
	var plan virtualClusterCredentialsModel
	diags := req.Plan.Get(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	vci, found := getVirtualClusterIDWithDeprecation(
		plan.VirtualClusterID, plan.VirtualClusterIDOld, &resp.Diagnostics,
	)
	if !found {
		return // Diagnostics handled by helper.
	}

	// Obtain virtual cluster info
	cluster, err := r.client.GetVirtualCluster(vci)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error Reading WarpStream Virtual Cluster",
			"Could not read WarpStream Virtual Cluster ID "+vci+": "+err.Error(),
		)
		return
	}

	// Create new virtual cluster credentials.
	//
	// Write-only values are null in plan and state; read them from config.
	var passwordWO types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("password_wo"), &passwordWO)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Defence in depth. ConfigValidators skip unknown values, so an expression that is unknown
	// at plan time bypasses them there; Terraform core re-runs ValidateResourceConfig during the
	// apply walk once the value is known, which catches the last two of these before Create is
	// ever called. These guards exist so a future protocol change cannot turn that into a
	// credential created with a password nobody asked for.
	if passwordWO.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("password_wo"),
			"Unresolved Write-Only Password",
			"`password_wo` is still unknown during apply, so the provider cannot create the "+
				"credentials: ValueStringPointer() on an unknown value yields an empty string, "+
				"so it would send an empty password. Ensure any expression used for "+
				"`password_wo` can be resolved before apply.")
		return
	}
	if !passwordWO.IsNull() && !plan.Password.IsNull() && !plan.Password.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("password_wo"),
			"Invalid Attribute Combination",
			"`password` and `password_wo` cannot both be set.")
		return
	}
	if !passwordWO.IsNull() && plan.PasswordWOVersion.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("password_wo_version"),
			"Missing Write-Only Password Version",
			"`password_wo_version` must be set whenever `password_wo` is set: without it there "+
				"is no way to rotate the password later.")
		return
	}

	// Mutually exclusive via ConfigValidators, so at most one branch is taken.
	var importedPassword *string
	writeOnly := !passwordWO.IsNull()

	switch {
	case writeOnly:
		importedPassword = passwordWO.ValueStringPointer()
	case !plan.Password.IsUnknown() && !plan.Password.IsNull():
		importedPassword = plan.Password.ValueStringPointer()
	}

	c, err := r.client.CreateCredentials(plan.Name.ValueString(), plan.ClusterSuperuser.ValueBool(), plan.ReadOnly.ValueBool(), importedPassword, *cluster)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating WarpStream Virtual Cluster Credentials",
			"Could not create WarpStream Virtual Cluster Credentials, unexpected error: "+err.Error(),
		)
		return
	}

	// On the write-only path the secret must not reach state. `password` is Computed and was
	// planned unknown; resolving unknown to null is permitted and does not trip the post-apply
	// consistency check.
	password := types.StringValue(c.Password)
	if writeOnly {
		password = types.StringNull()
	}

	// Map response body to schema and populate Computed attribute values
	newPlan := virtualClusterCredentialsModel{
		ID:                types.StringValue(c.ID),
		Name:              types.StringValue(c.Name),
		AgentPoolID:       plan.AgentPoolID,
		CreatedAt:         types.StringValue(c.CreatedAt), // null
		UserName:          types.StringValue(c.UserName),
		Password:          password,
		PasswordWOVersion: plan.PasswordWOVersion,
		ClusterSuperuser:  types.BoolValue(c.ClusterSuperuser),
		ReadOnly:          types.BoolValue(c.ReadOnly),
	}

	setVirtualClusterIDWithDeprecation(plan, &newPlan)

	// Set state to fully populated data
	diags = resp.State.Set(ctx, newPlan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Read refreshes the Terraform state with the latest data.
func (r *virtualClusterCredentialsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state virtualClusterCredentialsModel
	diags := req.State.Get(ctx, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Obtain virtual cluster info
	vci, found := getVirtualClusterIDWithDeprecation(
		state.VirtualClusterID, state.VirtualClusterIDOld, &resp.Diagnostics,
	)

	if !found {
		return // Diagnostics handled by helper.
	}

	cluster, err := r.client.GetVirtualCluster(vci)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}

		resp.Diagnostics.AddError(
			"Error Reading WarpStream Virtual Cluster",
			"Could not read WarpStream Virtual Cluster ID "+vci+": "+err.Error(),
		)
		return
	}

	creds, err := r.client.GetCredentials(*cluster)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error Reading WarpStream Virtual Cluster Credentials",
			"Could not read WarpStream Virtual Cluster Credentials"+": "+err.Error(),
		)
		return
	}

	c, ok := creds[state.ID.ValueString()]
	if !ok {
		resp.State.RemoveResource(ctx)
		return
	}

	// Overwrite Virtual Cluster Credentials with refreshed state
	newState := virtualClusterCredentialsModel{
		ID:       types.StringValue(c.ID),
		Name:     types.StringValue(c.Name),
		UserName: types.StringValue(c.UserName),
		Password: state.Password,
		// Config-only: carry it forward or every refresh drops it and produces a permanent diff.
		PasswordWOVersion: state.PasswordWOVersion,
		AgentPoolID:       state.AgentPoolID,
		CreatedAt:         types.StringValue(c.CreatedAt),
		ClusterSuperuser:  types.BoolValue(c.ClusterSuperuser),
		ReadOnly:          types.BoolValue(c.ReadOnly),
	}

	setVirtualClusterIDWithDeprecation(state, &newState)

	// Set new state
	diags = resp.State.Set(ctx, &newState)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Update updates the resource and sets the updated Terraform state on success.
//
// Unreachable by construction: every configurable attribute carries a RequiresReplace plan
// modifier, and `password_wo` is write-only so it is null in both plan and state and can never
// produce a diff. Nothing else asserted that invariant, so assert it here rather than silently
// no-op'ing if a future non-replacing attribute is added.
func (r *virtualClusterCredentialsResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError(
		"Update Not Supported",
		"WarpStream credentials cannot be modified in place. Every configurable attribute of "+
			"this resource requires replacement, so this method should be unreachable; reaching "+
			"it means an attribute was added without a RequiresReplace plan modifier. Please "+
			"report this to the provider developers.",
	)
}

// Delete deletes the resource and removes the Terraform state on success.
func (r *virtualClusterCredentialsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	// Retrieve values from state
	var state virtualClusterCredentialsModel
	diags := req.State.Get(ctx, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Obtain virtual cluster info
	vci, found := getVirtualClusterIDWithDeprecation(
		state.VirtualClusterID, state.VirtualClusterIDOld, &resp.Diagnostics,
	)
	if !found {
		return // Diagnostics handled by helper.
	}

	cluster, err := r.client.GetVirtualCluster(vci)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return
		}

		resp.Diagnostics.AddError(
			"Error Reading WarpStream Virtual Cluster",
			"Could not read WarpStream Virtual Cluster ID "+vci+": "+err.Error(),
		)
		return
	}

	// Delete existing credentials
	err = r.client.DeleteCredentials(state.ID.ValueString(), *cluster)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return
		}

		resp.Diagnostics.AddError(
			"Error Deleting WarpStream Virtual Cluster Credentials",
			"Could not delete WarpStream Virtual Cluster Credentials, unexpected error: "+err.Error(),
		)
		return
	}
}

// ImportState imports the resource from the state.
func (r *virtualClusterCredentialsResource) ImportState(
	ctx context.Context,
	req resource.ImportStateRequest,
	resp *resource.ImportStateResponse,
) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)

	// This is a hacy thing because the read function expects `virtual_cluster_id` to be set.
	// Ideally the resource id would be in this format `${virtual_cluster_id}.${id}` so the
	// read function doesn't need to rely on things in the schema to do a lookup. Unfortuantly
	// the resource id is just `${id}` so we have to set `virtual_cluster_id` ahead of time to
	// prevent errors.

	var virtualClusterID *string

	virtualClusters, err := r.client.GetVirtualClusters()
	if err != nil {
		resp.Diagnostics.AddError(
			"Error Importing WarpStream Virtual Cluster Credential",
			"Could not list virtual clusters: "+err.Error(),
		)
		return
	}

	for _, vc := range virtualClusters {
		creds, err := r.client.GetCredentials(vc)
		if err != nil {

			// cluster could disappear between getting vcs and getting creds
			// If it's gone, just continue.
			if errors.Is(err, api.ErrNotFound) {
				continue
			}

			resp.Diagnostics.AddError(
				"Error Importing WarpStream Virtual Cluster Credential",
				"Could not list credentials in cluster "+vc.ID+": "+err.Error(),
			)
			return
		}

		if _, ok := creds[req.ID]; ok {
			virtualClusterID = &vc.ID
			break
		}
	}

	if virtualClusterID == nil {
		resp.Diagnostics.AddError(
			"Error Importing WarpStream Virtual Cluster Credential",
			"Could not find a cluster that this credential belongs to",
		)
		return
	}

	resp.State.SetAttribute(ctx, path.Root("virtual_cluster_id"), *virtualClusterID)

	resp.Diagnostics.AddWarning(
		"Imported Credentials Password Is Not In State",
		"The password of an imported credential is not available from the WarpStream API, so "+
			"`password` is null in state. Adding `password_wo` and `password_wo_version` to this "+
			"resource's configuration will REPLACE the credentials with a new username, locking "+
			"out any client still using the current ones. Omit both attributes to manage the "+
			"imported credentials without replacing them.",
	)
}

// getVirtualClusterIDWithDeprecation is a helper to read virtual cluster ID from the new or old field,
// whichever was set in the plan or state.
func getVirtualClusterIDWithDeprecation(vcIDnew, vcIDold types.String, diags *diag.Diagnostics) (string, bool) {
	if vcIDnew.IsNull() && vcIDold.IsNull() {
		diags.AddError(
			"Error Reading WarpStream Virtual Cluster",
			"Either `virtual_cluster` or `virtual_cluster_id` must be set",
		)
		return "", false
	}

	var vci string
	if !vcIDnew.IsNull() {
		vci = vcIDnew.ValueString()
	} else {
		vci = vcIDold.ValueString()
	}
	return vci, true
}

// getVirtualClusterIDWithDeprecation is a helper to set virtual cluster ID on the new or old field,
// whichever was set in the plan or state.
func setVirtualClusterIDWithDeprecation(
	state virtualClusterCredentialsModel,
	newState *virtualClusterCredentialsModel,
) {
	if !state.VirtualClusterID.IsNull() {
		newState.VirtualClusterID = state.VirtualClusterID
	}
	if !state.VirtualClusterIDOld.IsNull() {
		newState.VirtualClusterIDOld = state.VirtualClusterIDOld
	}
}
