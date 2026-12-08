from pathlib import Path

import pytest

from sod_checker.validation import (
    ROLE_PERMISSION_COLUMNS,
    USER_ROLE_COLUMNS,
    InputError,
    RuleConfigError,
    load_rules,
    parse_csv,
)

ROOT = Path(__file__).resolve().parents[1]


def test_examples():
    assert parse_csv((ROOT / "examples/user_roles.csv").read_bytes(), USER_ROLE_COLUMNS) == {
        ("U001", "PAYMENT_CLERK"),
        ("U001", "PAYMENT_APPROVER"),
        ("U002", "PAYMENT_CLERK"),
        ("U003", "UNKNOWN_ROLE"),
    }
    assert parse_csv(
        (ROOT / "examples/role_permissions.csv").read_bytes(), ROLE_PERMISSION_COLUMNS
    ) == {("PAYMENT_CLERK", "payments.create"), ("PAYMENT_APPROVER", "payments.approve")}
    rule, = load_rules(ROOT / "config/rules.yaml")
    assert (rule.id, rule.title, rule.severity, rule.permissions) == (
        "SOD-PAY-001", "Create and approve payments", "high", ("payments.create", "payments.approve")
    )


@pytest.mark.parametrize(
    ("columns", "csv", "expected"),
    [
        (USER_ROLE_COLUMNS, " role_id , user_id \r\n R1 , U1 \r\nR1,U1", ("U1", "R1")),
        (ROLE_PERMISSION_COLUMNS, "role_id,permission_id\n R1,p.read\nR1, p.read", ("R1", "p.read")),
    ],
)
def test_csv_trims_and_deduplicates_with_bom(columns, csv, expected):
    assert parse_csv(csv.encode("utf-8-sig"), columns) == {expected}


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "row 1"),
        (b"user_id,user_id\nU1,R1", "row 1"),
        (b"user_id,role_id,extra", "row 1"),
        (b"user_id,role_id\nSECRET", "row 2"),
        (b"user_id,role_id\nSECRET, ", "row 2, role_id"),
        (b'user_id,role_id\n"SECRET,R1', "row 2"),
        (b'user_id,role_id\nSECRET,"R1\nR2"', "row 2, role_id"),
        (b"user_id,role_id\nSECRET,\xff", "UTF-8"),
    ],
)
def test_csv_errors_reference_location_without_cells(data, message):
    with pytest.raises(InputError, match=message) as error:
        parse_csv(data, USER_ROLE_COLUMNS)
    assert "SECRET" not in str(error.value)


VALID_RULE = (
    "  - id: DEMO-1\n"
    "    title: Example\n"
    "    severity: high\n"
    "    permissions: [demo.create, demo.approve]\n"
)


@pytest.mark.parametrize(
    ("document", "error"),
    [
        ("", "top-level"),
        ("rules: []", "nonempty"),
        ("rules: [", "malformed"),
        ("rules: !!python/object:example.Test {}", "malformed"),
        ("rules: []\nrules: []", "duplicate key"),
        ("rules:\n" + VALID_RULE * 2, "duplicate rule id"),
        ("rules:\n" + VALID_RULE.replace("high", "urgent"), "severity"),
        ("rules:\n" + VALID_RULE.replace("title: Example", "title: null"), "title"),
        ("rules:\n" + VALID_RULE.replace("id: DEMO-1", "id: true"), "id"),
        ("rules:\n" + VALID_RULE.replace("    title: Example\n", ""), "expected id"),
        ("rules:\n" + VALID_RULE.replace(", demo.approve", ""), "two distinct"),
        ("rules:\n" + VALID_RULE.replace("demo.approve", "demo.create"), "two distinct"),
        ("rules:\n" + VALID_RULE.replace("demo.approve", "'untrusted text'"), "canonical"),
    ],
)
def test_invalid_rules_fail_clearly(tmp_path, document, error):
    path = tmp_path / "rules.yaml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(RuleConfigError, match=error):
        load_rules(path)


def test_missing_rules_fail_clearly(tmp_path):
    with pytest.raises(RuleConfigError, match="could not read"):
        load_rules(tmp_path / "missing.yaml")
