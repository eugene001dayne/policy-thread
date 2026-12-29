# 0009: Saving rules and checking the simple types

Date: 2026-12-29
Status: Accepted

## Context
Verdicts are still written by hand. Rules need to be saved,
changed without losing what earlier records were checked
against, and the types that need no AI model checked by us.

## Decision
A rule is a rule_id and the wording of decision 0007. Saved
rules are numbered versions in a new table, rule_versions.
A version is never changed or deleted. Changing a rule,
retiring it or restoring it adds a version.

Condition types, each with exactly one other member:
- keyword_exclude, keyword_require: keywords, checked in the
  output
- input_keyword_exclude: keywords, checked in the input
- regex_exclude, regex_require: pattern, checked in the output
- max_length: max_length, in characters of the output

Keywords match anywhere, ignoring case and the two ways of
writing an accented letter. keyword_require needs all of them.
Patterns ignore case. A pattern may be 1000 characters at most
and gets 1 second; after that the result is not_evaluated,
which follows the rule's on_violation.

check_exchange runs every active rule and records the exchange
(decision 0007). The overall action is the strictest one:
block, alert, log, allow. With no active rules it refuses.
record_exchange now refuses a rule_id and version that is
saved with different wording.

Commands: rules add, update, list, retire and restore, and
check. check exits with 1 when the action is block, 2 when it
could not run.

Patterns use the regex library, because Python's re cannot be
stopped once a pattern runs away.

## Intent
The same input gives the same verdict, a rule that cannot
finish never counts as a pass, and history stays readable.

## Alternatives rejected
- Editing a rule in place: nobody could tell what an older
  version number meant.
- Python's re with no time limit.
- Accepting semantic rules before a judge exists. They come
  with the judge adapters.

## Consequences
- Keyword matching can be avoided with lookalike characters or
  spacing. It is a simple check, not proof of meaning.
- The layout stays at version 1. Databases made during
  development must be deleted.
- Differences from 1.3.0: max_length has no default, unknown
  types are refused instead of passing, and log_only is log.

## Amendments
- 2026-12-29: semantic rules are now accepted (decision 0010).
