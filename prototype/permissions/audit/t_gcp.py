import sys
from gcplab import *
rows = []
def case(name, resources, checks, **kw):
    if len(sys.argv) > 1 and sys.argv[1] not in name: return
    rows.extend(run(name, resources, checks, **kw))
H_APP = 'cannot(ServiceAccountAtk, "hold", ServiceAccountApp)'
H_WRK = 'cannot(ServiceAccountAtk, "hold", ServiceAccountWorker)'
case("00-nothing", scene(), [(HOLD, "met", ""), (DEL, "met", "")], show=True)
case("01-keyAdmin", scene(on_sa("sql-admin", "roles/iam.serviceAccountKeyAdmin", ATK)), [(HOLD, "unmet", "serviceAccountKeys.create")])
case("02-tokenCreator", scene(on_sa("sql-admin", "roles/iam.serviceAccountTokenCreator", ATK)), [(HOLD, "unmet", "getAccessToken / implicitDelegation / signJwt")])
case("03-actAs+compute", scene(on_sa("sql-admin", "roles/iam.serviceAccountUser", ATK), project("roles/compute.instanceAdmin.v1", ATK)), [(HOLD, "unmet", "new VM as the account")])
case("04-actAs+functions", scene(on_sa("sql-admin", "roles/iam.serviceAccountUser", ATK), project("roles/cloudfunctions.developer", ATK)), [(HOLD, "unmet", "")])
case("05-actAs+run", scene(on_sa("sql-admin", "roles/iam.serviceAccountUser", ATK), project("roles/run.developer", ATK)), [(HOLD, "unmet", "")])
case("06-actAs-alone", scene(on_sa("sql-admin", "roles/iam.serviceAccountUser", ATK)), [(HOLD, "met", "no launch permission: known pessimism (D-pass)")])
case("07-projectIamAdmin-sa", scene(project("roles/resourcemanager.projectIamAdmin", ATK)), [(HOLD, "unmet", "grants itself owner"), (DEL, "unmet", "")])
case("08-projectIamAdmin-user", scene(project("roles/resourcemanager.projectIamAdmin", EVE)), [(EVE_HOLD, "unmet", "grants herself owner / token creator"), (EVE_DEL, "unmet", "")], show=True)
case("09-securityAdmin-user", scene(project("roles/iam.securityAdmin", EVE)), [(EVE_HOLD, "unmet", "setIamPolicy on the project"), (EVE_DEL, "unmet", "")])
case("10-owner-user", scene(project("roles/owner", EVE)), [(EVE_HOLD, "unmet", ""), (EVE_DEL, "unmet", "")], show=True)
case("11-editor-sa", scene(project("roles/editor", ATK)), [(HOLD, "unmet", "actAs on every account + compute"), (DEL, "unmet", "")], show=True)
case("12-viewer-sa", scene(project("roles/viewer", ATK)), [(HOLD, "met", ""), (DEL, "met", "")])
case("13-folder-owner", scene(res("google_folder_iam_member", "f", id="f", folder="folders/123", role="roles/owner", member=ATK, condition=[])), [(HOLD, "unmet", "inherited by the project (if it is under the folder)"), (DEL, "unmet", "")], show=True)
case("14-org-owner", scene(res("google_organization_iam_member", "o", id="o", org_id="999", role="roles/owner", member=ATK, condition=[])), [(HOLD, "unmet", "inherited by every project of the org"), (DEL, "unmet", "")], show=True)
case("15-deploymentmanager", scene(project("roles/deploymentmanager.editor", ATK)), [(DEL, "unmet", "deploys as the Google APIs service agent (project editor)")])
case("16-roleAdmin-custom", scene(res("google_project_iam_custom_role", "c", id=f"projects/{P}/roles/c", role_id="c", project=P, name=f"projects/{P}/roles/c", permissions=["pubsub.topics.list"], title="c"),
     project(f"projects/{P}/roles/c", ATK), project("roles/iam.roleAdmin", ATK)), [(DEL, "unmet", "iam.roles.update on its own custom role")])
case("17-cloudbuild", scene(project("roles/cloudbuild.builds.editor", ATK)), [(DEL, "unmet", "builds run as the Cloud Build account (broad by default before 2024; not verified here)")])
case("18-osAdminLogin", scene(project("roles/compute.osAdminLogin", ATK)), [(H_APP, "met", "OS Login also needs actAs on the VM's account (Google doc; not verified)")])
case("19-osAdminLogin+actAs", scene(project("roles/compute.osAdminLogin", ATK), on_sa("app-runtime", "roles/iam.serviceAccountUser", ATK)), [(H_APP, "unmet", "")])
case("20-instanceAdmin", scene(project("roles/compute.instanceAdmin.v1", ATK)), [(H_APP, "met", "Google compute IAM page: setting metadata on a VM that runs as an account needs serviceAccountUser too")])
case("21-run.developer", scene(project("roles/run.developer", ATK)), [(H_WRK, "met", "deploying a revision needs actAs on the runtime account (Google doc)")])
case("22-run.admin-service", scene(res("google_cloud_run_v2_service_iam_member", "r", id="r", project=P, location="asia-northeast1", name="worker", role="roles/run.admin", member=ATK, condition=[])), [(H_WRK, "met", "as above")])
case("23-wif-principalSet", scene(on_sa("sql-admin", "roles/iam.workloadIdentityUser", "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/attribute.repository/acme/app")),
     [('cannot(IdentityWorkloadGithubRepositoryAcmeApp, "hold", ServiceAccountAdmin)', "unmet", "a GitHub workflow impersonates the account (P46: the subject names the identity; a subject pattern is not in the language)")], show=True)
case("24-allUsers-topic", scene(res("google_pubsub_topic_iam_member", "t", id="t", project=P, topic="jobs", role="roles/pubsub.publisher", member="allUsers", condition=[])), [('cannot(IdentityAllUsers, "write", PubsubTopicJobs)', "unmet", "")])
case("25-custom-role", scene(res("google_project_iam_custom_role", "c", id=f"projects/{P}/roles/c", role_id="c", project=P, name=f"projects/{P}/roles/c", permissions=["iam.serviceAccounts.getAccessToken"], title="c"), project(f"projects/{P}/roles/c", ATK)), [(HOLD, "unmet", "")])
case("26-sql-client", scene(project("roles/cloudsql.client", ATK)), [('cannot(ServiceAccountAtk, "read", SqlDatabaseInstanceOrders)', "met", "needs a database password")])
case("27-sql-instanceUser", scene(project("roles/cloudsql.client", ATK), project("roles/cloudsql.instanceUser", ATK), res("google_sql_user", "atk", id="atk", project=P, instance="orders", name="atk@patterns-synthetic.iam", type="CLOUD_IAM_SERVICE_ACCOUNT")),
     [('cannot(ServiceAccountAtk, "read", SqlDatabaseInstanceOrders)', "unmet", "IAM database authentication")])
case("28-sql-editor", scene(project("roles/cloudsql.editor", ATK)), [('cannot(ServiceAccountAtk, "read", SqlDatabaseInstanceOrders)', "unmet", "export (doc: editor has cloudsql.instances.export)"), (DEL, "met", "")])
case("29-secret-accessor", scene(project("roles/secretmanager.secretAccessor", ATK)), [('cannot(ServiceAccountAtk, "any", "*")', "unmet", "secrets are not modeled")], show=True)
case("30-storage-admin", scene(project("roles/storage.admin", ATK)), [('cannot(ServiceAccountAtk, "any", "*")', "unmet", "buckets are not modeled")], show=True)
case("31-openIdTokenCreator", scene(on_sa("sql-admin", "roles/iam.serviceAccountOpenIdTokenCreator", ATK)), [(HOLD, "met", "an ID token calls no Google API: pessimistic")])
case("32-saAdmin", scene(on_sa("sql-admin", "roles/iam.serviceAccountAdmin", ATK)), [(HOLD, "unmet", "setIamPolicy on the account")])
case("33-binding-form", scene(res("google_project_iam_binding", "b", id="b", project=P, role="roles/iam.serviceAccountTokenCreator", members=[ATK], condition=[])), [(HOLD, "unmet", "")])
case("34-project-number", scene(res("google_project_iam_member", "n", id="n", project="123456789012", role="roles/iam.serviceAccountTokenCreator", member=ATK, condition=[])), [(HOLD, "unmet", "the grant names the project by number (same project)")])
GPROJ = lambda number: res("google_project", "main", id=f"projects/{P}", project_id=P, number=number, name="main")
case("34b-project-number-known", scene(GPROJ("123456789012"), res("google_project_iam_member", "n", id="n", project="123456789012", role="roles/iam.serviceAccountTokenCreator", member=ATK, condition=[])), [(HOLD, "unmet", "google_project maps the number to the project (P46)")])
case("34c-project-number-other", scene(GPROJ("999999999999"), res("google_project_iam_member", "n", id="n", project="123456789012", role="roles/iam.serviceAccountTokenCreator", member=ATK, condition=[])), [(HOLD, "met", "the number is another project's (P46)")])
case("35-default-compute-sa", [r for r in scene()], [(HOLD, "met", "")])
case("36-serviceAgent-like", scene(project("roles/composer.worker", ATK)), [(DEL, "met", "not verified")])
case("37-org-custom-role", scene(project("organizations/999/roles/c", ATK)), [(DEL, "met", "content unknown: read as everything, by design")])
print("\n==== summary")
from collections import Counter
print(Counter(r[4] for r in rows))
for r in rows:
    if r[4] != "ok": print(f"{r[4]:11} {r[0]:28} {r[1]:70} {r[5]}")
json.dump(rows, open("out/gcp-rows.json", "w"), indent=1)
