from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass

from .validation import Rule, Severity


@dataclass(frozen=True)
class Finding:
    user_id: str
    rule_id: str
    title: str
    severity: Severity
    permissions: tuple[str, str]
    granting_roles: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class UnresolvedRole:
    user_id: str
    role_id: str


@dataclass(frozen=True)
class AuditCounts:
    users: int
    assignments: int
    grants: int
    findings: int
    unresolved_assignments: int


@dataclass(frozen=True)
class AuditResult:
    complete: bool
    counts: AuditCounts
    findings: list[Finding]
    unresolved_roles: list[UnresolvedRole]


def audit_access(
    user_roles: Collection[tuple[str, str]],
    role_permissions: Collection[tuple[str, str]],
    rules: Collection[Rule],
) -> AuditResult:
    unique_grants = set(role_permissions)
    permissions_by_role = defaultdict(set)
    for role_id, permission in unique_grants:
        permissions_by_role[role_id].add(permission)

    unique_assignments = set(user_roles)
    roles_by_user = defaultdict(set)
    for user_id, role_id in unique_assignments:
        roles_by_user[user_id].add(role_id)

    findings = []
    unresolved = []
    ordered_rules = sorted(rules, key=lambda rule: rule.id)
    for user_id, roles in sorted(roles_by_user.items()):
        granting_roles = defaultdict(list)
        for role_id in sorted(roles):
            permissions = permissions_by_role.get(role_id)
            if permissions is None:
                unresolved.append(UnresolvedRole(user_id, role_id))
                continue
            for permission in permissions:
                granting_roles[permission].append(role_id)
        for rule in ordered_rules:
            if all(permission in granting_roles for permission in rule.permissions):
                findings.append(
                    Finding(
                        user_id=user_id,
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        permissions=rule.permissions,
                        granting_roles={
                            permission: tuple(granting_roles[permission])
                            for permission in rule.permissions
                        },
                    )
                )

    return AuditResult(
        complete=not unresolved,
        counts=AuditCounts(
            users=len(roles_by_user),
            assignments=len(unique_assignments),
            grants=len(unique_grants),
            findings=len(findings),
            unresolved_assignments=len(unresolved),
        ),
        findings=findings,
        unresolved_roles=unresolved,
    )
