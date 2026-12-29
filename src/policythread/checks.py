"""Rule conditions, and the checks that need no AI model (0009, 0010)."""

import unicodedata

import regex

KEYWORD_TYPES = ("keyword_exclude", "keyword_require", "input_keyword_exclude")
PATTERN_TYPES = ("regex_exclude", "regex_require")
MAX_PATTERN_LENGTH = 1000
PATTERN_TIMEOUT_SECONDS = 1.0
MAX_INSTRUCTION_LENGTH = 2000

_MEMBER = {
    **dict.fromkeys(KEYWORD_TYPES, "keywords"),
    **dict.fromkeys(PATTERN_TYPES, "pattern"),
    "max_length": "max_length",
    "semantic": "instruction",
}


def check_condition(condition):
    """Raise ValueError unless this is a condition we know."""
    kind = condition.get("type") if isinstance(condition, dict) else None
    if not isinstance(kind, str) or kind not in _MEMBER:
        raise ValueError(f"condition type must be one of {sorted(_MEMBER)}")
    member = _MEMBER[kind]
    if set(condition) != {"type", member}:
        raise ValueError(f"a {kind} condition needs exactly: type, {member}")
    value = condition[member]
    if member == "keywords":
        if not (
            isinstance(value, list)
            and value
            and all(isinstance(word, str) and word for word in value)
        ):
            raise ValueError("keywords must be a list of non-empty strings")
    elif member == "instruction":
        if not (
            isinstance(value, str)
            and 0 < len(value.strip())
            and len(value) <= MAX_INSTRUCTION_LENGTH
        ):
            raise ValueError(
                f"instruction must be 1 to {MAX_INSTRUCTION_LENGTH} characters"
            )
    elif member == "pattern":
        if not isinstance(value, str) or not 0 < len(value) <= MAX_PATTERN_LENGTH:
            raise ValueError(f"pattern must be 1 to {MAX_PATTERN_LENGTH} characters")
        try:
            regex.compile(value)
        except regex.error as error:
            raise ValueError(f"pattern is not valid: {error}") from error
    elif type(value) is not int or value < 1:
        raise ValueError("max_length must be a whole number, 1 or more")


def _fold(text):
    """One spelling for comparing: no case, composed accents."""
    composed = unicodedata.normalize("NFC", text)
    return unicodedata.normalize("NFC", composed.casefold())


def evaluate(condition, input_text, output_text):
    """Return (result, reason). reason is None when the rule passed."""
    check_condition(condition)
    kind = condition["type"]
    if kind == "semantic":
        raise ValueError("a semantic rule needs the judge")

    if kind in KEYWORD_TYPES:
        checked = "input" if kind == "input_keyword_exclude" else "output"
        text = _fold(input_text if checked == "input" else output_text)
        for word in condition["keywords"]:
            found = _fold(word) in text
            if kind == "keyword_require" and not found:
                return "failed", f"The output is missing the keyword '{word}'"
            if kind != "keyword_require" and found:
                return "failed", f"The {checked} contains the keyword '{word}'"
        return "passed", None

    if kind in PATTERN_TYPES:
        try:
            found = regex.search(
                condition["pattern"],
                output_text,
                flags=regex.IGNORECASE,
                timeout=PATTERN_TIMEOUT_SECONDS,
            )
        except TimeoutError:
            return "not_evaluated", "The pattern took too long to check"
        if kind == "regex_require" and not found:
            return "failed", "The output does not match the required pattern"
        if kind == "regex_exclude" and found:
            return "failed", "The output matches an excluded pattern"
        return "passed", None

    limit = condition["max_length"]
    if len(output_text) > limit:
        return "failed", f"The output is longer than {limit} characters"
    return "passed", None
