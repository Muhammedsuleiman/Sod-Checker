from pathlib import Path

from sod_checker.engine import AuditCounts, UnresolvedRole, audit_access
from sod_checker.validation import ROLE_PERMISSION_COLUMNS, USER_ROLE_COLUMNS, load_rules, parse_csv

ROOT = Path(__file__).resolve().parents[1]
RULE_FILE = ROOT / "config/rules.yaml"
CREATE = "payments.create"
APPROVE = "payments.approve"


def test_sample_cross_role_conflict_and_unmapped_user():
    result = audit_access(
        parse_csv((ROOT / "examples/user_roles.csv").read_bytes(), USER_ROLE_COLUMNS),
        parse_csv((ROOT / "examples/role_permissions.csv").read_bytes(), ROLE_PERMISSION_COLUMNS),
        load_rules(RULE_FILE),
    )
    assert not result.complete
    assert result.counts == AuditCounts(3, 4, 2, 1, 1)
    assert result.unresolved_roles == [UnresolvedRole("U003", "UNKNOWN_ROLE")]
    finding, = result.findings
    assert (finding.user_id, finding.rule_id, finding.severity) == ("U001", "SOD-PAY-001", "high")
    assert finding.permissions == (CREATE, APPROVE)
    assert finding.granting_roles == {CREATE: ("PAYMENT_CLERK",), APPROVE: ("PAYMENT_APPROVER",)}


def test_same_role_conflict_preserves_multiple_granting_roles_and_unresolved_assignment():
    result = audit_access(
        [("U1", "B"), ("U1", "A"), ("U1", "A"), ("U1", "UNKNOWN")],
        [("A", CREATE), ("A", APPROVE), ("B", CREATE), ("A", CREATE)],
        load_rules(RULE_FILE),
    )
    assert not result.complete
    assert result.counts == AuditCounts(1, 3, 3, 1, 1)
    assert result.unresolved_roles == [UnresolvedRole("U1", "UNKNOWN")]
    finding, = result.findings
    assert finding.granting_roles == {CREATE: ("A", "B"), APPROVE: ("A",)}


def test_permission_pair_split_between_users_is_not_a_finding():
    result = audit_access(
        [("U1", "A"), ("U2", "B")],
        [("A", CREATE), ("B", APPROVE)],
        load_rules(RULE_FILE),
    )
    assert result.complete
    assert result.findings == []


def test_additional_yaml_rule_and_stable_order(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(
        RULE_FILE.read_text(encoding="utf-8")
        + "\n  - id: SOD-PAY-000\n"
        "    title: Create and release payments\n"
        "    severity: medium\n"
        "    permissions: [payments.create, payments.release]\n",
        encoding="utf-8",
    )
    rules = load_rules(path)
    assignments = [("U2", "A"), ("U1", "A"), ("U2", "UNKNOWN"), ("U1", "UNKNOWN")]
    grants = [("A", CREATE), ("A", APPROVE), ("A", "payments.release")]
    result = audit_access(assignments, grants, rules)
    assert result == audit_access(assignments[::-1], grants[::-1], rules[::-1])
    assert [(finding.user_id, finding.rule_id) for finding in result.findings] == [
        ("U1", "SOD-PAY-000"),
        ("U1", "SOD-PAY-001"),
        ("U2", "SOD-PAY-000"),
        ("U2", "SOD-PAY-001"),
    ]
    assert result.unresolved_roles == [UnresolvedRole("U1", "UNKNOWN"), UnresolvedRole("U2", "UNKNOWN")]
