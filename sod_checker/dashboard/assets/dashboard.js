"use strict";

const byId = (id) => document.getElementById(id);
const form = byId("audit-form");
const userRoles = byId("user-roles");
const rolePermissions = byId("role-permissions");
const includeNotes = byId("include-notes");
const auditButton = byId("run-audit");
const sampleButton = byId("run-sample");
const resultSource = byId("result-source");
const results = byId("results");
const placeholder = byId("empty-results");
const statusMessage = byId("audit-status");
const errorMessage = byId("audit-error");

const counts = [
  ["users", "Users"],
  ["assignments", "Assignments"],
  ["grants", "Grants"],
  ["findings", "Findings"],
  ["unresolved_assignments", "Unmapped assignments"],
];

const noteMessages = {
  unconfigured: "AI notes are unavailable. Configure Gemini to request advisory notes.",
  unavailable: "AI notes could not be generated. The audit results are still available.",
  partial: "Some AI notes could not be generated. The audit results are still available.",
  not_applicable: "There are no findings to annotate with AI notes.",
};

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function syncRunButton() {
  auditButton.disabled = form.getAttribute("aria-busy") === "true"
    || !userRoles.files.length || !rolePermissions.files.length;
}

for (const [input, nameId] of [[userRoles, "user-file-name"], [rolePermissions, "role-file-name"]]) {
  function syncFilename() {
    const name = input.files[0]?.name;
    const label = byId(nameId);
    label.textContent = name || "No file selected";
    label.title = name || "";
    syncRunButton();
  }
  input.addEventListener("change", syncFilename);
  syncFilename();
}

function setBusy(busy) {
  form.setAttribute("aria-busy", String(busy));
  for (const control of [userRoles, rolePermissions, includeNotes, sampleButton]) {
    control.disabled = busy;
  }
  syncRunButton();
}

function renderFinding(finding, notesByRule) {
  const article = node("article", "finding");
  const heading = node("div", "finding-top");
  heading.append(
    node("h4", "", finding.title),
    node("span", "tag severity", `${finding.severity} severity`),
  );
  article.append(heading, node("p", "finding-id", `${finding.user_id} · ${finding.rule_id}`));

  const evidence = node("dl", "evidence");
  evidence.setAttribute("aria-label", "Conflicting permissions and granting roles");
  for (const permission of finding.permissions) {
    const row = node("div", "evidence-row");
    const roles = node("dd");
    for (const role of finding.granting_roles[permission]) {
      roles.append(node("span", "", role));
    }
    row.append(node("dt", "", permission), roles);
    evidence.append(row);
  }
  article.append(evidence);

  const note = notesByRule.get(finding.rule_id);
  if (note?.status === "available" && note.text) {
    const advisory = node("div", "advisory");
    advisory.append(node("strong", "", "Advisory AI note"), node("p", "", note.text));
    article.append(advisory);
  }
  return article;
}

function renderUnmapped(assignments) {
  if (!assignments.length) {
    return node("p", "empty-message", "No unmapped roles were reported.");
  }
  const table = node("table", "unmapped");
  table.setAttribute("aria-labelledby", "unmapped-title");
  const header = table.createTHead().insertRow();
  for (const label of ["User ID", "Role ID"]) {
    const column = node("th", "", label);
    column.scope = "col";
    header.append(column);
  }
  const body = table.createTBody();
  for (const assignment of assignments) {
    const row = body.insertRow();
    row.insertCell().textContent = assignment.user_id;
    row.insertCell().textContent = assignment.role_id;
  }
  return table;
}

function renderAudit(audit, sample, wantsNotes) {
  const summary = byId("summary");
  summary.replaceChildren();
  for (const [key, label] of counts) {
    const metric = node("div", "metric");
    metric.append(node("dt", "", label), node("dd", "", audit.counts[key]));
    summary.append(metric);
  }

  const completeness = byId("completeness");
  completeness.classList.toggle("incomplete", !audit.complete);
  completeness.textContent = audit.complete
    ? "Audit complete. All supplied role assignments were checked."
    : "Audit incomplete: some role assignments could not be checked";

  const notes = wantsNotes ? audit.notes : null;
  const notesByRule = new Map((notes?.by_rule ?? []).map((note) => [note.rule_id, note]));
  const notesStatus = byId("notes-status");
  const noteMessage = notes ? noteMessages[notes.status] : "";
  notesStatus.textContent = noteMessage || "";
  notesStatus.hidden = !noteMessage;

  const findings = byId("findings");
  findings.replaceChildren();
  for (const finding of audit.findings) {
    findings.append(renderFinding(finding, notesByRule));
  }
  if (!audit.findings.length) {
    findings.append(node("p", "empty-message", audit.complete
      ? "No conflicts were found under the configured rules."
      : "No findings were confirmed. Unmapped roles could still grant conflicting permissions."));
  }
  byId("unmapped").replaceChildren(renderUnmapped(audit.unresolved_roles));

  resultSource.textContent = sample ? "Synthetic sample data" : "Uploaded CSVs";
  resultSource.hidden = false;
  placeholder.hidden = true;
  results.hidden = false;
  statusMessage.textContent = `${completeness.textContent} Findings: ${audit.counts.findings}.`;
}

class AuditError extends Error {}

async function loadSample(filename) {
  const response = await fetch(`/dashboard/samples/${filename}`);
  if (!response.ok) {
    throw new AuditError("Could not load the bundled sample files. Try again or upload both CSVs.");
  }
  return response.blob();
}

async function requestAudit(files, wantsNotes) {
  const data = new FormData();
  data.append("user_roles", files[0], "user_roles.csv");
  data.append("role_permissions", files[1], "role_permissions.csv");
  const response = await fetch(`/audit?include_notes=${wantsNotes}`, { method: "POST", body: data });
  if (response.ok) return response.json();

  if (response.status >= 500) {
    throw new AuditError("The audit server could not complete this request. Try again.");
  }

  const body = await response.json().catch(() => null);
  const detail = typeof body?.detail === "string"
    ? body.detail.replace(/^user_roles:/, "User-to-role assignments:")
      .replace(/^role_permissions:/, "Role-to-permission mapping:")
    : "";
  const reason = response.status === 413 ? "Upload too large." : "The audit could not read the uploads.";
  throw new AuditError(detail ? `${reason} ${detail}` : reason);
}

async function runAudit(sample) {
  const wantsNotes = !sample && includeNotes.checked;
  setBusy(true);
  results.hidden = true;
  resultSource.hidden = true;
  errorMessage.hidden = true;
  placeholder.hidden = false;
  byId("empty-title").textContent = sample ? "Running sample audit" : "Running audit";
  byId("empty-description").textContent = "Checking assignments against the configured rules.";
  statusMessage.textContent = byId("empty-title").textContent;
  try {
    const files = sample
      ? await Promise.all([loadSample("user_roles.csv"), loadSample("role_permissions.csv")])
      : [userRoles.files[0], rolePermissions.files[0]];
    const audit = await requestAudit(files, wantsNotes);
    renderAudit(audit, sample, wantsNotes);
  } catch (error) {
    placeholder.hidden = true;
    statusMessage.textContent = "";
    errorMessage.textContent = error instanceof AuditError
      ? error.message
      : "Could not get an audit result. Check that the local server is running and try again.";
    errorMessage.hidden = false;
  } finally {
    setBusy(false);
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!auditButton.disabled) runAudit(false);
});

sampleButton.addEventListener("click", () => runAudit(true));
