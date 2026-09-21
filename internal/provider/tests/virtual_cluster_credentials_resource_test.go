package tests

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
	"github.com/stretchr/testify/require"
	"github.com/warpstreamlabs/terraform-provider-warpstream/internal/provider/api"
)

func TestAccVirtualClusterCredentialsResourceDeletePlan(t *testing.T) {
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// Create credential
			{
				Config: testAccVirtualClusterCredentialsResource_withSuperuser(true),
				Check:  testAccVirtualClusterCredentialsResourceCheck(true),
			},
			// Pre delete credential and try planning
			{
				PreConfig: func() {
					client, err := api.NewClientDefault()
					require.NoError(t, err)

					virtualCluster, err := client.FindVirtualCluster(fmt.Sprintf("vcn_test_acc_%s", nameSuffix))
					require.NoError(t, err)

					credentials, err := client.GetCredentials(*virtualCluster)
					require.NoError(t, err)

					var vcCredentialID string
					for cID, credential := range credentials {
						if credential.Name == fmt.Sprintf("ccn_test_%s", nameSuffix) {
							vcCredentialID = cID
							break
						}
					}
					require.NotEmpty(t, vcCredentialID)

					err = client.DeleteCredentials(vcCredentialID, *virtualCluster)
					require.NoError(t, err)
				},
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
				RefreshState:       true,
				RefreshPlanChecks: resource.RefreshPlanChecks{
					PostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("warpstream_virtual_cluster_credentials.test", plancheck.ResourceActionCreate),
					},
				},
			},
			// Create credential
			{
				Config: testAccVirtualClusterCredentialsResource_withSuperuser(true),
				Check:  testAccVirtualClusterCredentialsResourceCheck(true),
			},
			// Delete virtual cluster and try planning
			{
				PreConfig: func() {
					client, err := api.NewClientDefault()
					require.NoError(t, err)

					virtualCluster, err := client.FindVirtualCluster(fmt.Sprintf("vcn_test_acc_%s", nameSuffix))
					require.NoError(t, err)

					err = client.DeleteVirtualCluster(virtualCluster.ID, virtualCluster.Name)
					require.NoError(t, err)
				},
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
				RefreshState:       true,
				RefreshPlanChecks: resource.RefreshPlanChecks{
					PostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("warpstream_virtual_cluster.default", plancheck.ResourceActionCreate),
						plancheck.ExpectResourceAction("warpstream_virtual_cluster_credentials.test", plancheck.ResourceActionCreate),
					},
				},
			},
		},
	})
}

// Pins the legacy `password` path, which persists the secret to Terraform state by design and
// remains supported until a major version removes it. It runs on every Terraform version in the
// matrix, unlike the write-only tests below, and is the regression guard for the plan-modifier
// change on `password`. Do not delete it to "fix" the security finding.
func TestAccVirtualClusterCredentialsResource(t *testing.T) {
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_withSuperuser(true),
				Check:  testAccVirtualClusterCredentialsResourceCheck(true),
			},
			{
				ResourceName: "warpstream_virtual_cluster_credentials.test",
				ImportState:  true,
				// Normally we would set this to true, however when importing the password becomes
				// nil. So we cannot actually verify the state.
				// ImportStateVerify: true,
			},
			{
				Config: testAccVirtualClusterCredentialsResource_withSuperuser(false),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("warpstream_virtual_cluster_credentials.test", plancheck.ResourceActionReplace),
						plancheck.ExpectSensitiveValue("warpstream_virtual_cluster_credentials.test", tfjsonpath.New("password")),
					},
				},
			},
			{
				Config: testAccVirtualClusterCredentialsResource_withSuperuser(false),
				Check:  testAccVirtualClusterCredentialsResourceCheck(false),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_vcField("virtual_cluster_id"),
				Check:  testAccVirtualClusterCredentialsResourceCheck(false),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_vcField("virtual_cluster"),
				Check:  testAccVirtualClusterCredentialsResourceCheck(false),
			},
			{
				Config:      testAccVirtualClusterCredentialsResource_vcFieldMissing(),
				ExpectError: regexp.MustCompile("Invalid Attribute Combination"),
			},
			// Workaround: re-run the first check so the TF framework cleans up the one with the error above.
			{
				Config: testAccVirtualClusterCredentialsResource_withSuperuser(true),
				Check:  testAccVirtualClusterCredentialsResourceCheck(true),
			},
		},
	})
}

// Pins that the legacy `password` argument still transmits an imported password and still
// persists it. Same note as above: do not delete it to "fix" the security finding.
func TestAccVirtualClusterCredentialsResourcePassword(t *testing.T) {
	nameSuffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_withPassword(nameSuffix, "S3cureP@ssw0rd!"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testAccVirtualClusterCredentialsResourceCheckPassword(nameSuffix, "S3cureP@ssw0rd!"),
					resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "password", "S3cureP@ssw0rd!"),
				),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_withPassword(nameSuffix, "S3cureP@ssw0rd!!"),
				Check: resource.ComposeAggregateTestCheckFunc(
					testAccVirtualClusterCredentialsResourceCheckPassword(nameSuffix, "S3cureP@ssw0rd!!"),
					resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "password", "S3cureP@ssw0rd!!"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("warpstream_virtual_cluster_credentials.test", plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
			},
		},
	})
}

func testAccVirtualClusterCredentialsResource_withSuperuser(su bool) string {
	return providerConfig + fmt.Sprintf(`
resource "warpstream_virtual_cluster" "default" {
	name = "vcn_test_acc_%s"
    tier = "dev"
}

resource "warpstream_virtual_cluster_credentials" "test" {
	name            = "ccn_test_%s"
	virtual_cluster_id = warpstream_virtual_cluster.default.id
	cluster_superuser = %t
  }
`, nameSuffix, nameSuffix, su)
}

func testAccVirtualClusterCredentialsResource_vcField(vcFieldName string) string {
	return providerConfig + fmt.Sprintf(`
resource "warpstream_virtual_cluster" "default" {
	name = "vcn_test_acc_%s"
    tier = "dev"
}

resource "warpstream_virtual_cluster_credentials" "test" {
	name            = "ccn_test_%s"
	%s = warpstream_virtual_cluster.default.id
	cluster_superuser = false
  }
`, nameSuffix, nameSuffix, vcFieldName)
}

func testAccVirtualClusterCredentialsResource_vcFieldMissing() string {
	return providerConfig + fmt.Sprintf(`
resource "warpstream_virtual_cluster" "default" {
	name = "vcn_test_acc_%s"
    tier = "dev"
}

resource "warpstream_virtual_cluster_credentials" "test" {
	name            = "ccn_test_%s"
	cluster_superuser = false
  }
`, nameSuffix, nameSuffix)
}

func testAccVirtualClusterCredentialsResource_withPassword(nameSuffix string, password string) string {
	return providerConfig + fmt.Sprintf(`
resource "warpstream_virtual_cluster" "default" {
	name = "vcn_test_acc_%s"
    tier = "dev"
}

resource "warpstream_virtual_cluster_credentials" "test" {
	name            = "ccn_test_%s"
	virtual_cluster_id = warpstream_virtual_cluster.default.id
	password        = "%s"
	cluster_superuser = false
  }
`, nameSuffix, nameSuffix, password)
}

func testAccVirtualClusterCredentialsResourceCheckPassword(nameSuffix string, password string) resource.TestCheckFunc {
	return resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttrSet("warpstream_virtual_cluster_credentials.test", "username"),
		resource.TestCheckResourceAttrSet("warpstream_virtual_cluster_credentials.test", "password"),
		resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "password", password),
		resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "name", "ccn_test_"+nameSuffix),
		resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "cluster_superuser", "false"),
	)
}

func testAccVirtualClusterCredentialsResourceCheck(su bool) resource.TestCheckFunc {
	return resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttrSet("warpstream_virtual_cluster_credentials.test", "username"),
		resource.TestCheckResourceAttrSet("warpstream_virtual_cluster_credentials.test", "password"),
		// resource.TestCheckResourceAttrSet("warpstream_virtual_cluster_credentials.test", "created_at"),
		resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "name", "ccn_test_"+nameSuffix),
		resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "cluster_superuser", fmt.Sprintf("%t", su)),
		resource.TestCheckResourceAttr("warpstream_virtual_cluster_credentials.test", "read_only", "false"),
	)
}

const credentialsResourceName = "warpstream_virtual_cluster_credentials.test"

// requires1_11 gates the write-only tests. NB: SkipBelow marks the test SKIPPED, which go test
// reports as a PASS, so a green run on a pre-1.11 CLI proves nothing. CI asserts `--- PASS` and
// not `--- SKIP` on the 1.11 leg for exactly this reason.
var requires1_11 = []tfversion.TerraformVersionCheck{
	tfversion.SkipBelow(tfversion.Version1_11_0),
}

// TestAccVirtualClusterCredentialsWriteOnlyHappyPath applies with `password_wo` and asserts the
// secret never reaches state.
func TestAccVirtualClusterCredentialsWriteOnlyHappyPath(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-1", 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
					resource.TestCheckResourceAttr(credentialsResourceName, "password_wo_version", "1"),
					resource.TestCheckResourceAttrSet(credentialsResourceName, "username"),
					resource.TestCheckResourceAttr(credentialsResourceName, "name", "ccn_test_"+suffix),
				),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyMigration starts from an existing credential whose
// server-generated plaintext password IS in state, moves it onto the write-only path, then back
// again. Both transitions drive `password` across null on a Computed attribute, which is what
// the useStateForUnknownIncludingNull plan modifier exists for.
func TestAccVirtualClusterCredentialsWriteOnlyMigration(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnlyGenerated(suffix),
				Check: resource.ComposeAggregateTestCheckFunc(
					// Backward compatibility: the legacy path still persists the password.
					resource.TestCheckResourceAttrSet(credentialsResourceName, "password"),
				),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-2", 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(credentialsResourceName, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
					resource.TestCheckResourceAttr(credentialsResourceName, "password_wo_version", "1"),
				),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnlyGenerated(suffix),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(credentialsResourceName, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(credentialsResourceName, "password"),
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password_wo_version"),
				),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyRotation proves the rotation trigger works: bumping
// `password_wo_version` forces a replace. The RequiresReplace() sits on a plain Int64Attribute,
// not on the write-only one, which is what makes it fire at all.
func TestAccVirtualClusterCredentialsWriteOnlyRotation(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-3", 1),
				Check:  resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-4", 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(credentialsResourceName, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
					resource.TestCheckResourceAttr(credentialsResourceName, "password_wo_version", "2"),
				),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyVersionOnlyBump covers bumping the version WITHOUT
// changing `password_wo`. A practitioner doing this gets a replace with the same password - a
// no-op rotation that looks like a real one. Asserting it pins the semantic.
func TestAccVirtualClusterCredentialsWriteOnlyVersionOnlyBump(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-5", 1),
				Check:  resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
			},
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-5", 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(credentialsResourceName, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
					resource.TestCheckResourceAttr(credentialsResourceName, "password_wo_version", "2"),
				),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyImport pins the ImportStateVerifyIgnore list.
// ImportStateVerify is the assertion that matters: it fails if an import ever materialises the
// secret into state, since `password` and `password_wo` are null on both sides of the compare.
//
// ImportStatePersist is deliberately not set. A persisted import reuses this working directory,
// so importing an address the first step already applied fails with "Resource already managed by
// Terraform"; persisting requires the import to be the first step, which in turn rules out
// ImportStateVerify because there is no prior state to compare against.
func TestAccVirtualClusterCredentialsWriteOnlyImport(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-6", 1),
				Check:  resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
			},
			{
				Config:            testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-6", 1),
				ResourceName:      credentialsResourceName,
				ImportState:       true,
				ImportStateVerify: true,
				// created_at is "" in state after Create because the create API response
				// doesn't return it (state only gets populated on a later refresh). This is a
				// pre-existing defect unrelated to write-only arguments - see the same gap
				// (and its own commented-out created_at check) in
				// TestAccVirtualClusterCredentialsResourcePassword - so it's ignored here
				// rather than fixed as part of this change.
				ImportStateVerifyIgnore: []string{"password_wo_version", "created_at"},
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyConflict asserts `password` and `password_wo` cannot
// both be set. Config validation only - no cluster or credential is created.
func TestAccVirtualClusterCredentialsWriteOnlyConflict(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      testAccVirtualClusterCredentialsResource_writeOnlyBothPasswords(suffix),
				ExpectError: regexp.MustCompile("Invalid Attribute Combination"),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyVersionRequired covers both directions of the
// RequiredTogether pair: `password_wo` with no version, and a stale version with no
// `password_wo` (the more realistic one - a practitioner removing the secret and forgetting
// the counter).
func TestAccVirtualClusterCredentialsWriteOnlyVersionRequired(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      testAccVirtualClusterCredentialsResource_writeOnlyNoVersion(suffix),
				ExpectError: regexp.MustCompile("Invalid Attribute Combination"),
			},
			{
				Config:      testAccVirtualClusterCredentialsResource_writeOnlyVersionOnly(suffix),
				ExpectError: regexp.MustCompile("Invalid Attribute Combination"),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsWriteOnlyUnknownAtPlan drives `password_wo` from an expression
// that is unknown at plan time, which is the shape the docs recommend (the secret arriving from
// another resource or an ephemeral resource) and the one the literal-value tests above cannot
// reach. Two behaviours only this shape exercises: ConfigValidators skip unknown values, so
// neither Conflicting nor RequiredTogether can see the pair at plan time and core has to re-run
// ValidateResourceConfig during the apply walk once the cluster id is known; and Create's
// `password_wo` unknown guard is the backstop if that ever stops happening.
//
// The interpolation depends on warpstream_virtual_cluster.default.id, so the value is unknown
// until the cluster is created, in the same apply. The implicit post-apply empty-plan check
// makes this a permanent-diff assertion too - an unknown-sourced write-only value must settle
// exactly like a literal one.
func TestAccVirtualClusterCredentialsWriteOnlyUnknownAtPlan(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   requires1_11,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccVirtualClusterCredentialsResource_writeOnlyUnknown(suffix),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password"),
					resource.TestCheckNoResourceAttr(credentialsResourceName, "password_wo"),
					resource.TestCheckResourceAttr(credentialsResourceName, "password_wo_version", "1"),
					resource.TestCheckResourceAttrSet(credentialsResourceName, "username"),
					resource.TestCheckResourceAttr(credentialsResourceName, "name", "ccn_test_"+suffix),
				),
			},
		},
	})
}

// TestAccVirtualClusterCredentialsPre111Rejected asserts a pre-1.11 CLI gets a clear error
// rather than a silently ignored `password_wo`. Named outside the `WriteOnly` prefix on
// purpose: it skips on the 1.11 leg, which is where CI counts the write-only tests.
func TestAccVirtualClusterCredentialsPre111Rejected(t *testing.T) {
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	resource.Test(t, resource.TestCase{
		TerraformVersionChecks: []tfversion.TerraformVersionCheck{
			tfversion.SkipAbove(tfversion.Version1_10_0),
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      testAccVirtualClusterCredentialsResource_writeOnly(suffix, "wo-test-not-a-real-secret-10", 1),
				ExpectError: regexp.MustCompile("WriteOnly Attribute Not Allowed"),
			},
		},
	})
}

func testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix string) string {
	return providerConfig + fmt.Sprintf(`
resource "warpstream_virtual_cluster" "default" {
  name = "vcn_test_acc_%s"
  tier = "dev"
}
`, suffix)
}

func testAccVirtualClusterCredentialsResource_writeOnly(suffix, password string, version int) string {
	return testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix) + fmt.Sprintf(`
resource "warpstream_virtual_cluster_credentials" "test" {
  name                = "ccn_test_%s"
  virtual_cluster_id  = warpstream_virtual_cluster.default.id
  password_wo         = "%s"
  password_wo_version = %d
  cluster_superuser   = false
}
`, suffix, password, version)
}

// testAccVirtualClusterCredentialsResource_writeOnlyUnknown interpolates the cluster id into
// `password_wo`, so the value is unknown at plan time. The prefix keeps the secret non-empty
// even if the id were ever to interpolate as empty.
func testAccVirtualClusterCredentialsResource_writeOnlyUnknown(suffix string) string {
	return testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix) + fmt.Sprintf(`
resource "warpstream_virtual_cluster_credentials" "test" {
  name                = "ccn_test_%s"
  virtual_cluster_id  = warpstream_virtual_cluster.default.id
  password_wo         = "wo-test-not-a-real-secret-11-${warpstream_virtual_cluster.default.id}"
  password_wo_version = 1
  cluster_superuser   = false
}
`, suffix)
}

func testAccVirtualClusterCredentialsResource_writeOnlyGenerated(suffix string) string {
	return testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix) + fmt.Sprintf(`
resource "warpstream_virtual_cluster_credentials" "test" {
  name               = "ccn_test_%s"
  virtual_cluster_id = warpstream_virtual_cluster.default.id
  cluster_superuser  = false
}
`, suffix)
}

func testAccVirtualClusterCredentialsResource_writeOnlyBothPasswords(suffix string) string {
	return testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix) + fmt.Sprintf(`
resource "warpstream_virtual_cluster_credentials" "test" {
  name                = "ccn_test_%s"
  virtual_cluster_id  = warpstream_virtual_cluster.default.id
  password            = "wo-test-not-a-real-secret-7"
  password_wo         = "wo-test-not-a-real-secret-8"
  password_wo_version = 1
  cluster_superuser   = false
}
`, suffix)
}

func testAccVirtualClusterCredentialsResource_writeOnlyNoVersion(suffix string) string {
	return testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix) + fmt.Sprintf(`
resource "warpstream_virtual_cluster_credentials" "test" {
  name               = "ccn_test_%s"
  virtual_cluster_id = warpstream_virtual_cluster.default.id
  password_wo        = "wo-test-not-a-real-secret-9"
  cluster_superuser  = false
}
`, suffix)
}

func testAccVirtualClusterCredentialsResource_writeOnlyVersionOnly(suffix string) string {
	return testAccVirtualClusterCredentialsResource_writeOnlyCluster(suffix) + fmt.Sprintf(`
resource "warpstream_virtual_cluster_credentials" "test" {
  name                = "ccn_test_%s"
  virtual_cluster_id  = warpstream_virtual_cluster.default.id
  password_wo_version = 1
  cluster_superuser   = false
}
`, suffix)
}
