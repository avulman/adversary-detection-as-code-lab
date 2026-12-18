from pathlib import Path
import ipaddress
import json
import re

import yaml

from detection_common import (
    SIGMA_TESTS_DIR,
    SO_SIGMA_DIR,
    fail,
    list_sigma_files,
    load_test_config,
    log,
    rel,
    validate_fixture_manifest,
)

"""
Tests Sigma rules offline against JSON fixture events.

Supported Sigma semantics:
- a search identifier is a map (all fields must match) or a list of maps
  (any map may match)
- a list of values means any value may match, unless |all is used
- value modifiers: contains, startswith, endswith, cidr, all
- string values compare case-insensitively with * and ? wildcards
  (\\*, \\? and \\\\ escape them); numbers compare exactly, and a number
  equals the same number written as a string
- a null value matches when the field is absent or null
- conditions: and, or, not, parentheses, "1 of X*", "all of X*",
  "1 of them", "all of them"
- event fields are looked up as a flat key ("destination.port") first,
  then as nested objects

Anything else (other modifiers, keyword lists, aggregations) stops the test
with an error instead of silently not matching.

Every positive fixture must match and no negative fixture may match. Each
rule's test_config.json must declare every fixture in its "fixtures" manifest.
"""

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "cidr", "all"}
MISSING = object()


# error raised for Sigma features the local evaluator does not support
class SigmaEvalError(Exception):
    pass


# load and parse a Sigma YAML rule
def load_sigma_rule(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SigmaEvalError("Sigma rule must be a YAML object")
    detection = data.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaEvalError("Sigma rule needs a detection section with a condition")
    return data


# retrieve a value from an event by flat key, then by nested dotted path
def get_field(event: dict, field: str):
    if field in event:
        return event[field]
    current = event
    for part in field.split("."):
        if not isinstance(current, dict) or part not in current:
            return MISSING
        current = current[part]
    return current


# convert a Sigma string value with * and ? wildcards into a regex
def wildcard_regex(value: str, prefix: bool = False, suffix: bool = False) -> re.Pattern:
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    body = "".join(out)
    if prefix:
        body = ".*" + body
    if suffix:
        body = body + ".*"
    return re.compile(body, re.IGNORECASE | re.DOTALL)


# compare one event value against one expected value with modifiers
def value_matches(actual, expected, modifiers: list[str]) -> bool:
    if actual is MISSING or actual is None:
        return False

    if "cidr" in modifiers:
        try:
            network = ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            raise SigmaEvalError(f"Invalid cidr value '{expected}'")
        try:
            return ipaddress.ip_address(str(actual)) in network
        except ValueError:
            return False

    string_modifiers = [m for m in modifiers if m in {"contains", "startswith", "endswith"}]

    # numbers and booleans compare exactly (a numeric string equals the number)
    if isinstance(expected, bool) or (isinstance(expected, (int, float)) and not string_modifiers):
        if isinstance(actual, bool) or isinstance(expected, bool):
            return actual is expected
        if isinstance(actual, (int, float)):
            return actual == expected
        try:
            return float(str(actual).strip()) == expected
        except ValueError:
            return False

    if isinstance(actual, (dict, list)):
        return False

    contains = "contains" in string_modifiers
    pattern = wildcard_regex(
        str(expected),
        prefix=contains or "endswith" in string_modifiers,
        suffix=contains or "startswith" in string_modifiers,
    )
    return bool(pattern.fullmatch(str(actual)))


# evaluate one "field|modifiers: value(s)" entry against an event
def match_field(event: dict, key: str, expected) -> bool:
    field, *modifiers = key.split("|")
    unknown = [m for m in modifiers if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise SigmaEvalError(f"Unsupported Sigma modifier(s) {unknown} in '{key}'")
    if len([m for m in modifiers if m in {"contains", "startswith", "endswith", "cidr"}]) > 1:
        raise SigmaEvalError(f"Conflicting Sigma modifiers in '{key}'")

    actual = get_field(event, field)
    # multivalue event fields match if any value matches
    actual_values = actual if isinstance(actual, list) else [actual]

    expected_values = expected if isinstance(expected, list) else [expected]
    if not expected_values:
        raise SigmaEvalError(f"Empty value list in '{key}'")

    def one(value) -> bool:
        if value is None:
            return actual is MISSING or actual is None
        if isinstance(value, (dict, list)):
            raise SigmaEvalError(f"Nested value in '{key}' is not supported")
        return any(value_matches(a, value, modifiers) for a in actual_values)

    if "all" in modifiers:
        return all(one(v) for v in expected_values)
    return any(one(v) for v in expected_values)


# evaluate a search identifier: map = AND of fields, list of maps = OR
def match_search(event: dict, name: str, search) -> bool:
    if isinstance(search, dict):
        if not search:
            raise SigmaEvalError(f"Search identifier '{name}' is empty")
        return all(match_field(event, key, value) for key, value in search.items())
    if isinstance(search, list) and search and all(isinstance(item, dict) for item in search):
        return any(match_search(event, name, item) for item in search)
    raise SigmaEvalError(f"Search identifier '{name}' must be a map or a list of maps (keyword searches are not supported)")


# split a Sigma condition into tokens
def tokenize_condition(condition: str) -> list[str]:
    if "|" in condition:
        raise SigmaEvalError("Aggregation conditions (|) are not supported")
    return re.findall(r"\(|\)|[^\s()]+", condition)


# recursive descent parser for Sigma conditions, precedence:
#   x of > not > and > or
class ConditionParser:
    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.results = results

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SigmaEvalError("Unexpected end of condition")
        self.pos += 1
        return token

    def parse(self) -> bool:
        value = self.parse_or()
        if self.peek() is not None:
            raise SigmaEvalError(f"Unexpected token '{self.peek()}' in condition")
        return value

    def parse_or(self) -> bool:
        values = [self.parse_and()]
        while (self.peek() or "").lower() == "or":
            self.take()
            values.append(self.parse_and())
        return any(values)

    def parse_and(self) -> bool:
        values = [self.parse_not()]
        while (self.peek() or "").lower() == "and":
            self.take()
            values.append(self.parse_not())
        return all(values)

    def parse_not(self) -> bool:
        if (self.peek() or "").lower() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_primary()

    def parse_primary(self) -> bool:
        token = self.take()
        lowered = token.lower()

        if token == "(":
            value = self.parse_or()
            if self.take() != ")":
                raise SigmaEvalError("Missing closing parenthesis in condition")
            return value

        if lowered in {"1", "all"} and (self.peek() or "").lower() == "of":
            self.take()
            names = self.resolve_names(self.take())
            values = [self.results[name] for name in names]
            return all(values) if lowered == "all" else any(values)

        if lowered in {"and", "or", "not", "of", ")"}:
            raise SigmaEvalError(f"Unexpected '{token}' in condition")
        if re.fullmatch(r"\d+", token):
            raise SigmaEvalError(f"Only '1 of' and 'all of' are supported, got '{token} of'")
        if token not in self.results:
            raise SigmaEvalError(f"Condition references unknown search identifier '{token}'")
        return self.results[token]

    # expand "them" or a wildcard pattern to search identifier names
    def resolve_names(self, pattern: str) -> list[str]:
        if pattern == "them":
            names = [n for n in self.results if not n.startswith("_")]
        else:
            # only * is a wildcard in identifier patterns
            regex = re.compile(".*".join(re.escape(p) for p in pattern.split("*")))
            names = [n for n in self.results if regex.fullmatch(n)]
        if not names:
            raise SigmaEvalError(f"'of {pattern}' matches no search identifiers")
        return names


# evaluate a Sigma rule against one event
def evaluate_rule(rule: dict, event: dict) -> bool:
    detection = rule["detection"]
    condition = detection["condition"]
    if isinstance(condition, list):
        raise SigmaEvalError("Lists of conditions are not supported")
    if not isinstance(condition, str) or not condition.strip():
        raise SigmaEvalError("Condition must be a non-empty string")

    results = {
        name: match_search(event, name, search)
        for name, search in detection.items()
        if name not in {"condition", "timeframe"}
    }
    return ConditionParser(tokenize_condition(condition), results).parse()


# test one rule; returns a list of problems
def run_rule_test(rule_path: Path) -> list[str]:
    problems = []
    test_dir = SIGMA_TESTS_DIR / rule_path.relative_to(SO_SIGMA_DIR).with_suffix("")

    if not test_dir.is_dir():
        return [f"Missing Sigma test directory for {rule_path.name}: {rel(test_dir)}"]

    try:
        rule = load_sigma_rule(rule_path)
    except (yaml.YAMLError, SigmaEvalError) as e:
        return [f"Unable to load Sigma rule {rel(rule_path)}: {e}"]

    config = load_test_config(test_dir / "test_config.json", problems)
    if config is None:
        return problems
    fixtures = validate_fixture_manifest(test_dir, config, problems)

    log(f"Testing {rule_path.name}")

    for fixture in fixtures:
        if not fixture["path"].is_file():
            continue
        label = f"{fixture['key']} ({fixture.get('origin', '?')})"
        try:
            event = json.loads(fixture["path"].read_text(encoding="utf-8"))
            if not isinstance(event, dict):
                raise ValueError("fixture event must be a JSON object")
            matched = evaluate_rule(rule, event)
        except (ValueError, SigmaEvalError) as e:
            problems.append(f"{rel(fixture['path'])}: {e}")
            continue

        expected = fixture["kind"] == "positive"
        if matched == expected:
            outcome = "matched" if matched else "did not match"
            print(f"[PASS] {rule_path.name} {outcome} {label}")
        else:
            outcome = "did not match" if expected else "matched"
            print(f"[FAIL] {rule_path.name} {outcome} {label}")
            problems.append(f"{rule_path.name} {outcome} {fixture['kind']} fixture {rel(fixture['path'])}")

    return problems


def run_tests():
    sigma_files = list_sigma_files()
    if not sigma_files:
        fail(f"No Sigma detection files found in {rel(SO_SIGMA_DIR)}")

    problems = []
    for sigma_file in sigma_files:
        problems.extend(run_rule_test(sigma_file))

    if problems:
        for problem in problems:
            print(f"[FAIL] {problem}")
        fail(f"Sigma detection tests found {len(problems)} problem(s)")

    print("[PASS] All Sigma tests passed (all positives matched, no negatives matched)")


if __name__ == "__main__":
    run_tests()
