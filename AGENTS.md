# Project testing scope

The user wants minimal core tests, not high test coverage.

- Keep a small set of tests for essential behavior and material failure cases.
- Prefer an integration test over repeating the same contract at every wrapper layer.
- Add a regression for a concrete bug when it protects behavior the core tests miss.
- Do not pursue coverage targets, exhaustive state combinations, large acceptance matrices or randomized stress suites by default.
- Keep fixtures small. Share existing setup when it reduces code; do not build a general testing framework.
- Existing ADR test matrices describe earlier work. They do not override this newer user instruction or require preserving redundant tests.
- When pruning, preserve core safety and correctness checks and remove overlapping cases and unused fixtures together.
- Run checks appropriate to the change. Do not broaden testing after they pass without a concrete reason.

Keep implementation and documentation focused on the first usable two-machine Windows keyboard milestone. Avoid expanding supporting subsystems unless that milestone needs the work.
