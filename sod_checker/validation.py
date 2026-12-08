import csv
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from yaml.nodes import MappingNode

Severity = Literal["low", "medium", "high", "critical"]
SEVERITIES = ("low", "medium", "high", "critical")
RULE_ID = re.compile(r"[A-Z0-9][A-Z0-9_-]{0,63}")
PERMISSION_ID = re.compile(r"[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+")
USER_ROLE_COLUMNS = ("user_id", "role_id")
ROLE_PERMISSION_COLUMNS = ("role_id", "permission_id")


class InputError(ValueError):
    pass


class RuleConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    permissions: tuple[str, str]


class RulesLoader(yaml.SafeLoader):
    """Use safe YAML constructors and reject ambiguous mappings."""

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict:
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise RuleConfigError(f"rules YAML, line {node.start_mark.line + 1}: duplicate key")
        return mapping


def load_rules(path: Path) -> tuple[Rule, ...]:
    try:
        with path.open(encoding="utf-8-sig") as source:
            document = yaml.load(source, Loader=RulesLoader)
    except (OSError, UnicodeError) as exc:
        raise RuleConfigError("could not read the rules YAML as UTF-8") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}" if mark else ""
        raise RuleConfigError(f"malformed rules YAML{location}") from exc

    if not isinstance(document, dict) or document.keys() != {"rules"}:
        raise RuleConfigError("rules YAML must have a single top-level 'rules' key")
    if not isinstance(document["rules"], list) or not document["rules"]:
        raise RuleConfigError("'rules' must be a nonempty list")

    rules = []
    seen = set()
    for index, entry in enumerate(document["rules"], 1):
        location = f"rule #{index}"
        if not isinstance(entry, dict) or entry.keys() != {"id", "title", "severity", "permissions"}:
            raise RuleConfigError(f"{location}: expected id, title, severity, and permissions")
        rule_id = entry["id"]
        if not isinstance(rule_id, str) or not RULE_ID.fullmatch(rule_id):
            raise RuleConfigError(f"{location}: invalid id")
        if rule_id in seen:
            raise RuleConfigError(f"{location}: duplicate rule id")
        title = entry["title"]
        if not isinstance(title, str) or not title.strip():
            raise RuleConfigError(f"{location}: title must be nonempty text")
        severity = entry["severity"]
        if severity not in SEVERITIES:
            raise RuleConfigError(f"{location}: severity must be low, medium, high, or critical")
        permissions = entry["permissions"]
        if (
            not isinstance(permissions, list)
            or len(permissions) != 2
            or not all(
                isinstance(name, str) and len(name) <= 128 and PERMISSION_ID.fullmatch(name)
                for name in permissions
            )
            or permissions[0] == permissions[1]
        ):
            raise RuleConfigError(f"{location}: expected two distinct canonical permission names")
        seen.add(rule_id)
        rules.append(Rule(rule_id, title.strip(), severity, (permissions[0], permissions[1])))
    return tuple(rules)


def parse_csv(data: bytes, columns: tuple[str, str]) -> set[tuple[str, str]]:
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"UTF-8 decoding failed at byte {exc.start + 1}") from None

    reader = csv.reader(io.StringIO(source, newline=""), strict=True)
    line = 1
    try:
        header = [field.strip() for field in next(reader, [])]
        if len(header) != len(columns) or set(header) != set(columns):
            raise InputError(f"row 1: expected exactly the headers {', '.join(columns)}")
        first_index, second_index = (header.index(column) for column in columns)
        rows = set()
        while True:
            line = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                return rows
            if len(row) != len(columns):
                raise InputError(f"row {line}: expected exactly {len(columns)} cells")
            first, second = row[first_index].strip(), row[second_index].strip()
            for column, value in zip(columns, (first, second)):
                if not value:
                    raise InputError(f"row {line}, {column}: required cell is empty")
                if any(character in value for character in "\x00\r\n"):
                    raise InputError(f"row {line}, {column}: expected a single-line identifier")
            rows.add((first, second))
    except csv.Error:
        raise InputError(f"row {line}: malformed CSV or field too long") from None
