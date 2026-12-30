"""
Reading and validating rule files.

A rule with a mistake in it is worse than no rule: it loads, never
matches, and looks like quiet. So everything that can be checked without
events is checked here, and every problem in every file is reported at
once, with the file and the key.

The checks are written out instead of using JSON Schema. That avoids a
dependency, and the messages can say what to do about a problem.
"""

from __future__ import annotations

import difflib
import re
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from homesoc.common.patterns import SCOPE_PRIVATE, SCOPE_PUBLIC
from homesoc.common.severity import Severity
from homesoc.parse import event as vocabulary
from homesoc.rules.model import (
    ACTIONS,
    FIELDS,
    TYPE_SEQUENCE,
    TYPE_THRESHOLD,
    Condition,
    Match,
    Rule,
)

BUILTIN_DIR = Path(__file__).parent / "definitions"

PLATFORM_ANY = "any"

PLATFORMS = (vocabulary.PLATFORM_LINUX, vocabulary.PLATFORM_WINDOWS)

# Fields with a fixed set of values. A typo in one of these would
# otherwise be a rule that never matches.

_KNOWN_VALUES = {
    "platform": set(PLATFORMS),
    "source.scope": {SCOPE_PUBLIC, SCOPE_PRIVATE},
    "event.category": {vocabulary.CATEGORY_AUTHENTICATION},
    "event.action": {
        vocabulary.ACTION_SSH_LOGIN,
        vocabulary.ACTION_SUDO_AUTH,
        vocabulary.ACTION_WINDOWS_LOGON,
    },
    "event.outcome": {
        vocabulary.OUTCOME_SUCCESS,
        vocabulary.OUTCOME_FAILURE,
    },
}

_INTEGER_FIELDS = {"logon_type"}

_COMMON_KEYS = {
    "id",
    "title",
    "description",
    "type",
    "platform",
    "severity",
    "technique",
    "group_by",
    "message",
}

_OPTIONAL_KEYS = {"enabled", "response", "false_positives", "references"}

_TYPE_KEYS = {
    TYPE_THRESHOLD: ({"match", "threshold", "gap"}, {"distinct", "lasting"}),
    TYPE_SEQUENCE: ({"first", "then", "within"}, set()),
}

_ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")

_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")

_DURATION = re.compile(r"(\d+)([smhd])")

_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}

_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")


def parse_duration(text: str) -> Optional[timedelta]:
    """``30s``, ``5m``, ``24h`` or ``7d`` as a time span, or None."""

    found = _DURATION.fullmatch(text)

    if found is None or int(found[1]) == 0:
        return None

    try:
        return timedelta(**{_UNITS[found[2]]: int(found[1])})

    except OverflowError:
        return None


class RuleError(Exception):
    """One or more rule files are invalid. ``problems`` lists them all."""

    def __init__(self, problems: List[str]):
        self.problems = problems
        super().__init__("\n".join(problems))


# =============================================
# YAML
# =============================================


class _Loader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice in one mapping."""


def _mapping(loader: _Loader, node: yaml.MappingNode) -> dict:

    seen = set()

    for key_node, _ in node.value:

        key = loader.construct_object(key_node, deep=True)

        if not isinstance(key, str):
            raise yaml.constructor.ConstructorError(
                None, None, f"key {key!r} is not text", key_node.start_mark
            )

        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"{key!r} is given twice", key_node.start_mark
            )

        seen.add(key)

    return loader.construct_mapping(node, deep=True)


_Loader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping
)


# =============================================
# VALIDATION
# =============================================


def _suggest(word: Any, known: Iterable[str]) -> str:
    """The end of an error message: a likely fix, or the valid choices."""

    known = sorted(known)

    close = difflib.get_close_matches(str(word), known, n=1)

    if close:
        return f"did you mean {close[0]!r}?"

    return f"valid: {', '.join(known)}"


class _Checker:
    """
    Reads values from one rule file, collecting problems as it goes.

    Each method returns None for an invalid value and carries on, so one
    pass finds everything. The result is only used if there were no
    problems.
    """

    def __init__(self, name: str):
        self.name = name
        self.problems: List[str] = []

    def problem(self, key: str, text: str) -> None:
        self.problems.append(f"{self.name}: {key}: {text}")

    def keys(
        self, data: dict, required: set, optional: set, where: str = ""
    ) -> None:

        for key in sorted(required - data.keys()):
            self.problem(where + key, "missing")

        for key in data:
            if key not in required | optional:
                self.problem(
                    where + key,
                    f"unknown key; {_suggest(key, required | optional)}",
                )

    def text(self, data: dict, key: str) -> Optional[str]:

        if key not in data:
            return None

        value = data[key]

        if not isinstance(value, str) or not value.strip():
            self.problem(key, f"must be text, got {value!r}")
            return None

        return " ".join(value.split())

    def pattern(
        self, data: dict, key: str, regex: re.Pattern, example: str
    ) -> Optional[str]:

        value = self.text(data, key)

        if value is not None and not regex.fullmatch(value):
            self.problem(key, f"{value!r} should look like {example}")
            return None

        return value

    def choice(self, data: dict, key: str, valid: Iterable) -> Optional[str]:

        value = self.text(data, key)

        if value is not None and value not in valid:
            self.problem(
                key, f"{value!r} is not valid; {_suggest(value, valid)}"
            )
            return None

        return value

    def count(self, data: dict, key: str, where: str = "") -> Optional[int]:

        if key not in data:
            return None

        value = data[key]

        if type(value) is not int or value < 1:
            self.problem(
                where + key, f"must be a whole number from 1, got {value!r}"
            )
            return None

        return value

    def duration(self, data: dict, key: str) -> Optional[timedelta]:

        if key not in data:
            return None

        value = parse_duration(str(data[key]))

        if value is None:
            self.problem(
                key, f"{data[key]!r} should look like 30s, 5m, 24h or 7d"
            )

        return value

    def texts(self, data: dict, key: str) -> Tuple[str, ...]:

        value = data.get(key, [])

        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            self.problem(key, "must be a list of text")
            return ()

        return tuple(value)

    def response(self, data: dict) -> Tuple[str, ...]:

        actions = self.texts(data, "response")

        for action in actions:
            if action not in ACTIONS:
                self.problem(
                    "response",
                    f"{action!r} is not an action; {_suggest(action, ACTIONS)}",
                )

        # In order, without repeats.
        return tuple(dict.fromkeys(actions))

    def field(self, key: str, name: Any) -> bool:

        if isinstance(name, str) and name in FIELDS:
            return True

        self.problem(key, f"unknown field {name!r}; {_suggest(name, FIELDS)}")

        return False

    def group_by(self, data: dict) -> Tuple[str, ...]:

        if "group_by" not in data:
            return ()

        value = data["group_by"]

        if not isinstance(value, list) or not value:
            self.problem("group_by", "must be a list of at least one field")
            return ()

        names = [name for name in value if self.field("group_by", name)]

        if len(set(names)) != len(names):
            self.problem("group_by", "lists a field twice")

        return tuple(names)

    def match(self, data: dict, key: str, where: str = "") -> Optional[Match]:

        if key not in data:
            return None

        value = data[key]

        if not isinstance(value, dict) or not value:
            self.problem(where + key, "must have at least one condition")
            return None

        conditions = []

        for name, expected in value.items():

            here = f"{where}{key}.{name}"

            if not self.field(where + key, name):
                continue

            negated = isinstance(expected, dict)

            if negated:

                if set(expected) != {"not"}:
                    self.problem(here, "the only operator is 'not'")
                    continue

                expected = expected["not"]

            values = expected if isinstance(expected, list) else [expected]

            if not values:
                self.problem(here, "has no values")
                continue

            if all([self._value(here, name, item) for item in values]):
                conditions.append(Condition(name, frozenset(values), negated))

        return Match(tuple(conditions))

    def _value(self, here: str, name: str, value: Any) -> bool:

        wanted = int if name in _INTEGER_FIELDS else str

        if type(value) is not wanted:

            kind = "a whole number" if wanted is int else "text (try quotes)"

            self.problem(here, f"must be {kind}, got {value!r}")
            return False

        known = _KNOWN_VALUES.get(name)

        if known and value not in known:
            self.problem(
                here, f"{value!r} never occurs; {_suggest(value, known)}"
            )
            return False

        return True

    def message(self, data: dict, group_by: Tuple[str, ...]) -> Optional[str]:

        value = self.text(data, "message")

        if value is None:
            return None

        allowed = {"count", *group_by}

        for name in _PLACEHOLDER.findall(value):

            if name not in allowed:
                self.problem(
                    "message",
                    f"{{{name}}} is not available; use {{count}} or a "
                    f"field from group_by",
                )

        if re.search(r"[{}]", _PLACEHOLDER.sub("", value)):
            self.problem("message", "has an unmatched { or }")

        return value


# What a config override may change, and where that is in each rule type.
# The rest of a rule is what it detects; to change that, write a new one.

_OVERRIDES = {
    TYPE_THRESHOLD: {
        "enabled", "severity", "threshold", "gap", "lasting", "response"
    },
    TYPE_SEQUENCE: {"enabled", "severity", "threshold", "within", "response"},
}


def _apply_override(data: dict, override: Any, name: str) -> dict:
    """*data* with the settings from ``rules.overrides`` applied."""

    kind = data.get("type")

    where = f"rules.overrides.{Path(name).stem}"

    if not isinstance(override, dict):
        raise RuleError([f"{where}: must be a set of settings"])

    allowed = _OVERRIDES.get(kind, set())

    problems = [
        f"{where}.{key}: cannot be overridden; {_suggest(key, allowed)}"
        for key in override
        if key not in allowed
    ]

    if problems:
        raise RuleError(problems)

    data = {**data, **override}

    if kind == TYPE_SEQUENCE and "threshold" in override:

        data["first"] = {
            **data["first"],
            "at_least": data.pop("threshold"),
        }

    return data


def parse_rule(text: str, name: str, override: Any = None) -> Rule:
    """
    Build a rule from YAML text. *name* is the file name.

    *override* holds settings from the configuration, which replace the
    rule's own before it is checked, so they are checked too.

    Raises RuleError listing every problem found.
    """

    try:
        data = yaml.load(text, Loader=_Loader)

    except yaml.YAMLError as error:

        mark = getattr(error, "problem_mark", None)
        line = f"line {mark.line + 1}: " if mark else ""
        detail = getattr(error, "problem", None) or error

        raise RuleError([f"{name}: {line}{detail}"]) from error

    if not isinstance(data, dict):
        raise RuleError([f"{name}: must contain one rule"])

    if override is not None:

        # The rule as shipped must be sound by itself. It also makes the
        # structure safe to rely on, and a problem after this point can
        # only come from the override.

        parse_rule(text, name)

        data = _apply_override(data, override, name)

        name = f"{name} (with rules.overrides)"

    check = _Checker(name)

    kind = check.choice(data, "type", _TYPE_KEYS)

    if kind is None:

        # Without a type there is no telling which keys belong.

        if "type" not in data:
            check.problem("type", "missing")

        raise RuleError(check.problems)

    required, optional = _TYPE_KEYS[kind]

    check.keys(data, _COMMON_KEYS | required, _OPTIONAL_KEYS | optional)

    rule_id = check.pattern(data, "id", _ID, "linux-brute-force-source")

    if rule_id is not None and name.split(" ")[0] != f"{rule_id}.yml":
        check.problem("id", f"the file should be named {rule_id}.yml")

    platform = check.choice(data, "platform", (*PLATFORMS, PLATFORM_ANY))

    severity = check.choice(
        data, "severity", [level.name.lower() for level in Severity]
    )

    enabled = data.get("enabled", True)

    if not isinstance(enabled, bool):
        check.problem("enabled", f"must be true or false, got {enabled!r}")

    group_by = check.group_by(data)

    fields: Dict[str, Any] = {}

    if kind == TYPE_THRESHOLD:

        fields["match"] = check.match(data, "match")
        fields["threshold"] = check.count(data, "threshold")
        fields["gap"] = check.duration(data, "gap")
        fields["lasting"] = check.duration(data, "lasting")

        if fields["lasting"] and fields["threshold"] == 1:
            check.problem("lasting", "needs a threshold of at least 2")

        if "distinct" in data and check.field("distinct", data["distinct"]):

            fields["distinct"] = data["distinct"]

            if data["distinct"] in group_by:
                check.problem(
                    "distinct",
                    "is also in group_by, so there is only ever one value",
                )

    else:

        first = data.get("first")

        if isinstance(first, dict):
            check.keys(first, {"match", "at_least"}, set(), "first.")
            fields["match"] = check.match(first, "match", "first.")
            fields["threshold"] = check.count(first, "at_least", "first.")

        elif "first" in data:
            check.problem("first", "must have 'match' and 'at_least'")

        fields["then"] = check.match(data, "then")
        fields["within"] = check.duration(data, "within")

    rule_fields = dict(
        rule_id=rule_id,
        title=check.text(data, "title"),
        description=check.text(data, "description"),
        type=kind,
        platform=None if platform == PLATFORM_ANY else platform,
        technique=check.pattern(
            data, "technique", _TECHNIQUE, "T1110 or T1110.001"
        ),
        group_by=group_by,
        message=check.message(data, group_by),
        enabled=enabled,
        response=check.response(data),
        false_positives=check.texts(data, "false_positives"),
        references=check.texts(data, "references"),
        **fields,
    )

    if check.problems:
        raise RuleError(check.problems)

    return Rule(severity=Severity[severity.upper()], **rule_fields)


# =============================================
# LOADING
# =============================================


def rule_files(directory: Path) -> List[Path]:
    """The rule files in *directory*, by name."""

    return sorted(
        path
        for path in Path(directory).iterdir()
        if path.suffix in (".yml", ".yaml")
    )


def load_files(
    paths: Iterable[Path], overrides: Optional[dict] = None
) -> List[Rule]:
    """
    Load rule files, ordered by ID.

    Raises RuleError with the problems of every file, so they can all be
    fixed in one go. No rule is returned unless all are valid: running
    with some detections silently missing is not a safe fallback.
    """

    rules: Dict[str, Rule] = {}

    problems: List[str] = []

    paths = list(paths)

    unused = dict(overrides or {})

    for path in paths:

        try:
            rule = parse_rule(
                path.read_text(encoding="utf-8"),
                path.name,
                unused.pop(path.stem, None),
            )

        except RuleError as error:
            problems.extend(error.problems)
            continue

        except (OSError, UnicodeDecodeError) as error:
            problems.append(f"{path.name}: could not be read: {error}")
            continue

        if rule.rule_id in rules:
            problems.append(f"{path.name}: id: another file has this ID")

        rules[rule.rule_id] = rule

    names = [path.stem for path in paths]

    for name in unused:
        problems.append(
            f"rules.overrides.{name}: no such rule; {_suggest(name, names)}"
        )

    if problems:
        raise RuleError(problems)

    return [rules[rule_id] for rule_id in sorted(rules)]


def load(config) -> List[Rule]:
    """
    The rules this installation uses, with configured overrides applied.

    These are the ones that ship with Home SOC, plus any in
    ``rules.directory``.
    """

    paths = rule_files(BUILTIN_DIR)

    directory = config.rules_directory

    if directory is not None:

        if not directory.is_dir():
            raise RuleError([f"rules.directory: no such folder: {directory}"])

        paths += rule_files(directory)

    return load_files(paths, config.get("rules.overrides"))
