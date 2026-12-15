# AI access inventory

X0R shows OAuth grants and application permissions in the same workspace as the
[decision log](API.md#runs). Each row shows the app, provider,
scopes or permissions, user or tenant coverage, and flag reasons. Microsoft rows
include the resource API and publisher when available. Google OAuth rows include
the native-app and anonymous indicators from Directory API.

A completed scan refreshes the selected provider's snapshot for one workspace.
The list shows current grants with their first and last observation times. A
failed scan keeps the previous snapshot. Scan status and a sanitized error are
recorded in Core. Credentials and OAuth tokens stay out of the database.

## Microsoft 365

1. In the Microsoft Entra admin center, register a single-tenant app under
   **App registrations**. Record its directory (tenant) ID and application
   (client) ID. [Register an app](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)
2. Under **API permissions**, add Microsoft Graph **Application permissions**
   → `Directory.Read.All` and grant admin consent for your tenant.
3. Under **Certificates & secrets**, create a client secret. Set these
   environment variables in the shell or job that runs the scan.

| Variable | Value |
|---|---|
| `X0R_M365_TENANT_ID` | Directory (tenant) ID |
| `X0R_M365_CLIENT_ID` | Application (client) ID |
| `X0R_M365_CLIENT_SECRET` | Client secret value |

`Directory.Read.All` is the minimum single application permission for these
Graph v1.0 calls. It is required for listing delegated grants and also covers
service principals, app role assignments, and users. The scanner exchanges its
credentials for a Graph token and uses GET for all Graph requests.
[Delegated grants](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0),
[service principals](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0),
[app role assignments](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0),
[user lookup](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0).

`AllPrincipals` grants cover the tenant. `Principal` grants cover the named
user, with the directory object ID shown if the user is gone. Application roles
cover the tenant and are reported per assignment. If Graph supplies a role ID
whose name is unavailable, X0R shows the ID.

## Google Workspace

1. Install `x0r-core[inventory]`. In a Google Cloud project, enable the
   **Admin SDK API**, then create a service account and a JSON key.
   [Create a service account and key](https://support.google.com/workspacemigrate/answer/10839762)
2. As a Workspace super admin, open **Security → Access and data control →
   API controls → Manage Domain Wide Delegation**. Add the service account's
   numeric OAuth client ID with exactly these scopes.

   - `https://www.googleapis.com/auth/admin.directory.user.readonly`
   - `https://www.googleapis.com/auth/admin.directory.user.security`

3. Set these environment variables in the shell or job that runs the scan.

| Variable | Value |
|---|---|
| `X0R_GOOGLE_SA_FILE` | Path to the service account JSON key |
| `X0R_GOOGLE_ADMIN` | Email of a Workspace admin authorized to list users and their OAuth tokens |
| `X0R_GOOGLE_DWD_CSV` | Optional path to a domain-wide delegation CSV |

The scanner impersonates the admin and uses `users.list` across all domains in
the Workspace customer account, then `tokens.list` for each user. Google
requires `admin.directory.user.security` for `tokens.list` and offers no
read-only variant of that scope. The scope can also authorize writes. X0R
uses only GET requests against the Directory API.
[Google OAuth service accounts](https://developers.google.com/identity/protocols/oauth2/service-account),
[users.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list),
[tokens.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens/list).

### Domain-wide delegation CSV

Google's public Directory API has no list endpoint for domain-wide delegation
grants. Use the entries under **Manage Domain Wide Delegation** in the Admin
console. Export the list if available, or copy each client ID and the scopes
from **View details** into a local CSV. Use `client_id` and `scopes` as headers
and optionally add `app_name`. Space-separated scopes and quoted comma-separated
scopes both work. [Directory API reference](https://developers.google.com/workspace/admin/directory/reference/rest)

```csv
client_id,scopes,app_name
123456789012345678901,"https://www.googleapis.com/auth/drive.readonly,https://www.googleapis.com/auth/admin.directory.user.readonly",Example app
```

Pass `--dwd-csv PATH` to a Google scan or set `X0R_GOOGLE_DWD_CSV`. The file
replaces the previous domain-wide list on a successful scan. Omit the file to
keep the last imported list. A header-only file clears that list.

## Commands

```sh
x0r inventory scan --provider microsoft --workspace ws_...
x0r inventory scan --provider google --workspace ws_... --dwd-csv delegation.csv
x0r inventory list --workspace ws_... --ai-only --flagged --json
x0r inventory tag APP_ID approved --workspace ws_...
```

Run the CLI against the same `X0R_DATABASE_URL` as Core. Use `--workspace` or
`X0R_INVENTORY_WORKSPACE` when the database has multiple workspaces. The CLI
selects the workspace automatically when there is only one. Use one provider
tenant per workspace and provider. See the [inventory API](API.md#access-inventory)
to read the same data using a workspace key.

Each workspace can set one tag per app ID. `ai` marks the app as AI, `approved`
records approval, and `blocked` adds a flag. Tags are local annotations. Scope
flags still apply to approved apps.

## Flags and limits

| Flag | Meaning |
|---|---|
| `broad_mail` | Broad read or write access to mailbox contents |
| `broad_files` | Broad read or write access to Drive, OneDrive, or SharePoint files |
| `directory_admin` | Directory data access or administrative permissions |
| `tenant_wide` | The grant applies at tenant scope |
| `app_only_sensitive` | App-only access to mail, files, or directory data |
| `unresolved_permission` | Graph returned a role ID without a permission name |
| `blocked` | A workspace admin tagged the app as blocked |

The [catalog](../src/x0r_core/inventory/catalog.toml) matches confirmed client
IDs and known publishers. The vendor list is a starting point. Google
`tokens.list` supplies app names and client IDs, so use tags for Google apps
that the catalog cannot identify.

The inventory shows recorded grants. Effective access can be narrower due to
provider restrictions such as resource-specific access policies. Google
domain-wide data is as current as the CSV used to import it. Provider scanning
is read-only. Revocation comes in a later release.
