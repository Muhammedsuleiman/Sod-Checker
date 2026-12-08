# Segregation-of-Duties Checker

This local FastAPI demo audits synthetic ERP access exports. It joins user-to-role assignments with role-to-permission grants and flags users who hold both permissions in a YAML rule. Each finding carries the roles that grant each permission. The engine evaluates potential access conflicts. An audit does not establish that anyone used the permissions or committed fraud.

## Dashboard screenshots

The bundled synthetic sample shows U001's payment conflict and U003's unmapped role.

![Desktop dashboard showing U001's payment conflict, U003's unmapped role, and the incomplete-audit banner](docs/screenshots/dashboard-sample.png)

<details>
<summary>View the mobile dashboard</summary>

![Mobile dashboard showing the upload controls and the same synthetic audit results](docs/screenshots/dashboard-mobile.png)

</details>

## Run on Windows

Use PowerShell from the project folder with Python 3.13 installed. Run the setup commands once, then start the server. If PyCharm already created a Python 3.13 `.venv`, reuse it.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn sod_checker.api:create_app --factory --host 127.0.0.1 --port 8000
```

Open the dashboard at <http://127.0.0.1:8000/dashboard>. The dashboard and audit run offline after dependencies are installed. They use no database, Docker, local model, or API key. Use the localhost binding for this synthetic-data demo.

In a second PowerShell window in the project folder, run the sample audit.

```powershell
curl.exe --fail-with-body --silent --show-error -F "user_roles=@examples/user_roles.csv;type=text/csv" -F "role_permissions=@examples/role_permissions.csv;type=text/csv" http://127.0.0.1:8000/audit
```

Run the offline tests from the project folder.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

For the optional browser test, leave Uvicorn running with the default upload limit. Open a second PowerShell window and run this command using Node 24 and Chrome or Edge. The dashboard itself needs only Python.

```powershell
node --test tests/dashboard_browser.mjs
```

## Recruiter demo

1. Open <http://127.0.0.1:8000/dashboard> and click **Try sample data**. The result is labeled **Synthetic sample data** and uses AI notes off.
2. Under **Findings**, show how U001 can create payments through `PAYMENT_CLERK` and approve them through `PAYMENT_APPROVER`. U002 only has `PAYMENT_CLERK`, so the rule produces no finding for that user. Point to U003's `UNKNOWN_ROLE` under **Unmapped roles** and the incomplete-audit banner. The U001 finding still stands.

To demo file uploads, select [user_roles.csv](examples/user_roles.csv) under **User-to-role assignments** and [role_permissions.csv](examples/role_permissions.csv) under **Role-to-permission mapping**, then click **Run audit**.

To demo a new rule, append this entry under `rules:` in [config/rules.yaml](config/rules.yaml). Add the synthetic row `PAYMENT_APPROVER,payments.release` to a copy of `role_permissions.csv`. Restart the server and upload the two files using the copy for the mapping. U001 now has two findings. Remove the added rule to restore the original configuration.

```yaml
  - id: SOD-PAY-002
    title: Create and release payments
    severity: medium
    permissions: [payments.create, payments.release]
```

## Deploy to Render

[Deploy to Render](https://render.com/deploy?repo=https%3A%2F%2Fgithub.com%2FMuhammedsuleiman%2FSod-Checker)

Sign in to Render, connect the GitHub repository if prompted, and review and deploy the Blueprint. [render.yaml](render.yaml) configures a free Python web service with a health check at `/health`. Open the resulting service URL to reach the dashboard and click **Try sample data**. The public demo is for synthetic CSVs and requires no Gemini credentials. [Render deploy button documentation](https://render.com/docs/deploy-to-render)

## Inputs and rules

| Input | Required headers |
| --- | --- |
| `user_roles` | `user_id,role_id` |
| `role_permissions` | `role_id,permission_id` |

CSV inputs are UTF-8 with an optional BOM. Header order may vary. Header names and required cells are trimmed, matching is case-sensitive, and duplicate assignments and grants count once. Each file needs exactly its two headers. A header-only file represents an empty extract.

The server loads `config/rules.yaml` at startup with a safe YAML loader. Restart after editing it. The file must contain one top-level `rules` key with a nonempty list. Every entry requires these four fields.

| Field | Requirement |
| --- | --- |
| `id` | Unique, 1–64 characters, starts with an uppercase ASCII letter or digit, then uppercase ASCII letters, digits, hyphens, or underscores |
| `title` | Nonempty text |
| `severity` | `low`, `medium`, `high`, or `critical` |
| `permissions` | Exactly two distinct canonical names, each at most 128 characters, with at least two dot-separated segments. Each segment starts with a lowercase ASCII letter and can also contain digits, hyphens, or underscores. |

## API and request flow

- `GET /dashboard` serves plain HTML, CSS, and JavaScript from FastAPI. Both dashboard modes post multipart files to `/audit`. The sample button fetches two allowlisted bundled files and sends `include_notes=false`. The dashboard renders the API response as text and keeps no browser upload history.
- `GET /health` returns `{"status":"ok"}` after successful startup. An invalid rule file prevents startup.
- `POST /audit` accepts the two CSV fields as multipart files. Invalid multipart or CSV data returns `400`, oversized uploads return `413`, and a different body type returns `415`. Error messages identify the field and location where possible. Files are closed after processing, and the app keeps no export history.
- `SOD_MAX_UPLOAD_BYTES` sets the per-file limit at startup. It defaults to `1048576` bytes (1 MiB). For example, set `$env:SOD_MAX_UPLOAD_BYTES = '524288'` before starting the server for a 512 KiB limit. The total multipart body is capped at twice the configured file limit plus 16 KiB for multipart overhead. Both limits are enforced during streaming.

To use Swagger, open <http://127.0.0.1:8000/docs>, expand **POST /audit**, and select **Try it out**. Upload the example files in the matching fields and leave `include_notes` set to `false`. Swagger loads its interface assets from a CDN.

`uploads.py` caps and reads the multipart files. `validation.py` validates and deduplicates the CSV rows. `engine.py` indexes the grants by role, resolves each user's permissions, then checks each rule and records role evidence. `api.py` returns the result, with optional advisory text from `notes.py`. Findings sort by user ID and rule ID, and unresolved assignments sort by user ID and role ID.

The sample response has one finding, one unresolved assignment, and an incomplete audit. Counts are unique users from the assignments file, unique assignment rows, unique grant rows, findings, and unresolved assignment pairs.

```json
{
  "complete": false,
  "counts": {
    "users": 3,
    "assignments": 4,
    "grants": 2,
    "findings": 1,
    "unresolved_assignments": 1
  },
  "findings": [
    {
      "user_id": "U001",
      "rule_id": "SOD-PAY-001",
      "title": "Create and approve payments",
      "severity": "high",
      "permissions": ["payments.create", "payments.approve"],
      "granting_roles": {
        "payments.create": ["PAYMENT_CLERK"],
        "payments.approve": ["PAYMENT_APPROVER"]
      }
    }
  ],
  "unresolved_roles": [{"user_id": "U003", "role_id": "UNKNOWN_ROLE"}],
  "notes": {"status": "disabled", "by_rule": []}
}
```

## Optional Gemini notes

To enable the option, set the two environment variables in the PowerShell window that will run Uvicorn. Use a bare model ID that supports Gemini text generation. [.env.example](.env.example) lists the variable names. The server reads its process environment.

```powershell
$env:GEMINI_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'Gemini API key' -AsSecureString)).Password
$env:GEMINI_MODEL = Read-Host 'Gemini model ID'
```

Start or restart Uvicorn, then switch on **Include AI remediation notes** when running a file upload in the dashboard. You can also set `include_notes` to `true` in Swagger or send `POST /audit?include_notes=true`. Only the rule ID, severity, and canonical permission names are sent to the model. The Python engine determines findings before the provider is called. Notes are advisory and shared by all findings for the same rule within the request.

`notes.status` is `disabled` by default, `not_applicable` when there are no findings, or `unconfigured` when notes are requested for findings and the Gemini settings are missing or invalid. With a provider, it is `available` if all notes succeeded, `partial` if some succeeded, and `unavailable` if none succeeded. Each `by_rule` entry includes `rule_id`, `status`, and `text` (null for an unavailable or skipped note). An audit makes up to three calls for distinct rules in rule-ID order, with a five-second deadline per call. Additional entries have status `limit_reached`.

The offline tests verify success, failure, timeouts, and the outbound payload using mock providers and an HTTP mock transport. A live Gemini call has not been verified. [Gemini model catalog](https://aistudio.google.com/docs/models) · [Gemini REST reference](https://aistudio.google.com/api-reference/generate-content)

## Scope

The demo evaluates flat permission identifiers in a single organizational scope. It has no organization-level filters or compensating-control evaluation. It accepts the two documented synthetic CSV schemas and makes no claim of SAP certification or compatibility with native SAP exports. The app reports findings and never changes access.
