from pathlib import Path
import json
import re

from detection_common import (
    SPLUNK_DIR,
    SPLUNK_TESTS_DIR,
    fail,
    list_splunk_files,
    load_test_config,
    log,
    parse_splunk_detection,
    rel,
    validate_fixture_manifest,
)

"""
Tests Splunk detections offline against JSON fixture events.

The base search (everything before the first unquoted pipe) is parsed with
the same rules as Splunk's `search` command and evaluated against each
fixture. Commands after the pipe (table, sort, ...) are not evaluated.

Supported search syntax:
- field=value and field!=value comparisons; `index=` terms are ignored
  because fixtures are not stored in an index
- implicit AND between terms, explicit AND, OR, NOT and parentheses
- precedence as in Splunk: parentheses > NOT > OR > AND
  (so `a b OR c` means `a AND (b OR c)`)
- `*` is the only wildcard; values compare case-insensitively, field names
  are case-sensitive; `\\` and `\"` are unescaped in values
- multivalue (list) fields: `=` is true if any value matches, `!=` is true
  only if the field exists and no value matches; `NOT field=x` is also true
  when the field is absent

Anything else (bare keywords, <, >, lowercase and/or, functions) stops the
test with an error instead of being guessed.

Every positive fixture must match and no negative fixture may match. Each
rule's test_config.json must declare every fixture in its "fixtures" manifest.
"""

BOOLEAN_KEYWORDS = {"AND", "OR", "NOT"}


# error raised for search syntax the local evaluator does not support
class SplunkSearchError(Exception):
    pass


# extract only the base search portion before the first pipe outside quotes
def extract_base_search(query: str) -> str:
    in_quotes = False
    i = 0
    while i < len(query):
        ch = query[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "|" and not in_quotes:
            return query[:i].strip()
        i += 1
    return query.strip()


# split the base search into tokens: "(", ")", and terms
# a term runs until whitespace or a parenthesis outside double quotes
def tokenize(expr: str) -> list[str]:
    tokens = []
    i = 0
    n = len(expr)

    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()":
            tokens.append(ch)
            i += 1
            continue

        start = i
        in_quotes = False
        while i < n:
            c = expr[i]
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == '"':
                in_quotes = not in_quotes
            elif not in_quotes and (c.isspace() or c in "()"):
                break
            i += 1

        if in_quotes:
            raise SplunkSearchError(f"Unterminated quoted string starting at: {expr[start:start + 40]}")
        tokens.append(expr[start:i])

    return tokens


# join "field = value" written with spaces into one term
def merge_spaced_operators(tokens: list[str]) -> list[str]:
    merged = []
    i = 0
    while i < len(tokens):
        if tokens[i] in {"=", "!="} and merged and i + 1 < len(tokens):
            merged[-1] = merged[-1] + tokens[i] + tokens[i + 1]
            i += 2
            continue
        merged.append(tokens[i])
        i += 1
    return merged


# remove surrounding quotes and unescape \\ and \"
def unquote_value(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return re.sub(r'\\([\\"])', r"\1", value)


# split a term into (field, operator, value)
def parse_comparison(term: str) -> tuple[str, str, str]:
    match = re.match(r'^([A-Za-z_][A-Za-z0-9_.\-:]*)(!=|<=|>=|=|<|>)(.*)$', term, re.DOTALL)
    if not match:
        raise SplunkSearchError(
            f"Unsupported search term '{term}': bare keywords and lowercase and/or "
            "are not supported by the local evaluator"
        )

    field, operator, value = match.groups()
    if operator not in {"=", "!="}:
        raise SplunkSearchError(f"Unsupported operator '{operator}' in term '{term}'")
    if value == "":
        raise SplunkSearchError(f"Missing value in term '{term}'")
    if value.startswith('"') != value.endswith('"') or (value == '"'):
        raise SplunkSearchError(f"Badly quoted value in term '{term}'")
    if not value.startswith('"') and '"' in value:
        raise SplunkSearchError(f"Unexpected quote inside unquoted value in term '{term}'")

    return field, operator, unquote_value(value)


# recursive descent parser for Splunk search precedence:
#   and_expr := or_expr ([AND] or_expr)*
#   or_expr  := not_expr (OR not_expr)*
#   not_expr := NOT not_expr | primary
#   primary  := "(" and_expr ")" | comparison
class SearchParser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SplunkSearchError("Unexpected end of search expression")
        self.pos += 1
        return token

    # a term, NOT, or "(" can start an operand of an implicit AND
    def starts_operand(self, token: str | None) -> bool:
        return token is not None and token != ")" and token not in {"AND", "OR"}

    def parse(self):
        node = self.parse_and()
        if self.peek() is not None:
            raise SplunkSearchError(f"Unexpected token '{self.peek()}' in search expression")
        return node

    def parse_and(self):
        items = [self.parse_or()]
        while True:
            token = self.peek()
            if token == "AND":
                self.take()
                items.append(self.parse_or())
            elif self.starts_operand(token):
                items.append(self.parse_or())
            else:
                break
        # index= terms evaluate to TRUE; drop them from AND groups
        if len(items) > 1:
            items = [item for item in items if item != ("true",)] or [("true",)]
        return items[0] if len(items) == 1 else ("and", items)

    def parse_or(self):
        items = [self.parse_not()]
        while self.peek() == "OR":
            self.take()
            items.append(self.parse_not())
        return items[0] if len(items) == 1 else ("or", items)

    def parse_not(self):
        if self.peek() == "NOT":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        token = self.take()
        if token == "(":
            node = self.parse_and()
            if self.take() != ")":
                raise SplunkSearchError("Missing closing parenthesis in search expression")
            return node
        if token == ")" or token in BOOLEAN_KEYWORDS:
            raise SplunkSearchError(f"Unexpected '{token}' in search expression")

        field, operator, value = parse_comparison(token)
        # index= selects where events live; fixtures are not stored in an index
        if field.lower() == "index":
            if operator != "=":
                raise SplunkSearchError("Only index=<name> is supported for index terms")
            return ("true",)
        return ("cmp", field, operator, value)


# parse a base search into an AST
def parse_base_search(base_search: str):
    tokens = merge_spaced_operators(tokenize(base_search))
    if not tokens:
        return ("true",)
    return SearchParser(tokens).parse()


# render an AST so the parsed precedence is visible in logs
def format_ast(node) -> str:
    kind = node[0]
    if kind == "true":
        return "TRUE"
    if kind == "cmp":
        _, field, operator, value = node
        return f'{field}{operator}"{value}"'
    if kind == "not":
        return f"NOT {format_ast(node[1])}"
    joiner = " AND " if kind == "and" else " OR "
    return "(" + joiner.join(format_ast(child) for child in node[1]) + ")"


# compile a Splunk value pattern: only * is a wildcard, case-insensitive
def compile_pattern(value: str) -> re.Pattern:
    parts = [re.escape(part) for part in value.split("*")]
    return re.compile(".*".join(parts), re.IGNORECASE | re.DOTALL)


# values of a field as strings; [] when the field is absent or null
def field_values(event: dict, field: str) -> list[str]:
    if field not in event or event[field] is None:
        return []
    value = event[field]
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    return [str(value)]


def compare_field(event: dict, field: str, operator: str, value: str) -> bool:
    values = field_values(event, field)
    pattern = compile_pattern(value)
    any_match = any(pattern.fullmatch(v) for v in values)

    if operator == "=":
        return any_match
    # field!=x is false when the field is absent, unlike NOT field=x
    return bool(values) and not any_match


# evaluate the parsed expression tree against a single event
def eval_ast(node, event: dict) -> bool:
    kind = node[0]
    if kind == "true":
        return True
    if kind == "cmp":
        _, field, operator, value = node
        return compare_field(event, field, operator, value)
    if kind == "not":
        return not eval_ast(node[1], event)
    if kind == "and":
        return all(eval_ast(child, event) for child in node[1])
    if kind == "or":
        return any(eval_ast(child, event) for child in node[1])
    raise SplunkSearchError(f"Unsupported AST node '{kind}'")


def event_matches_base_search(event: dict, base_search: str) -> bool:
    return eval_ast(parse_base_search(base_search), event)


# fixtures keep the Splunk export shape {"preview": ..., "result": {...}}
def load_fixture_event(path: Path) -> dict:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("result"), dict):
        raw = raw["result"]
    if not isinstance(raw, dict):
        raise ValueError("fixture event must be a JSON object")
    return raw


# test one rule; returns a list of problems
def run_rule_test(rule_path: Path) -> list[str]:
    problems = []
    test_dir = SPLUNK_TESTS_DIR / rule_path.stem

    if not test_dir.is_dir():
        return [f"Missing test directory for {rule_path.name}: {rel(test_dir)}"]

    config = load_test_config(test_dir / "test_config.json", problems)
    if config is None:
        return problems
    if "expected_positive_min" in config:
        problems.append(
            f"{rel(test_dir / 'test_config.json')}: expected_positive_min is no longer "
            "supported; every positive fixture must match"
        )

    fixtures = validate_fixture_manifest(test_dir, config, problems)

    _, query = parse_splunk_detection(rule_path, problems)
    base_search = extract_base_search(query)
    try:
        ast = parse_base_search(base_search)
    except SplunkSearchError as e:
        problems.append(f"{rule_path.name}: {e}")
        return problems

    log(f"Testing {rule_path.name}")
    log(f"  parsed as: {format_ast(ast)}")

    for fixture in fixtures:
        if not fixture["path"].is_file():
            continue
        label = f"{fixture['key']} ({fixture.get('origin', '?')})"
        try:
            event = load_fixture_event(fixture["path"])
            matched = eval_ast(ast, event)
        except (ValueError, SplunkSearchError) as e:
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


def main():
    if not SPLUNK_DIR.is_dir():
        fail(f"Missing Splunk detections directory: {rel(SPLUNK_DIR)}")

    files = list_splunk_files()
    if not files:
        fail("No .spl files found")

    problems = []
    for rule_path in files:
        problems.extend(run_rule_test(rule_path))

    if problems:
        for problem in problems:
            print(f"[FAIL] {problem}")
        fail(f"Local Splunk detection tests found {len(problems)} problem(s)")

    print("[PASS] Local Splunk detection tests succeeded (all positives matched, no negatives matched)")


if __name__ == "__main__":
    main()
