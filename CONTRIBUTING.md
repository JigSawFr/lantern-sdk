# Contributing

The libraries follow the [Lantern specification](https://github.com/boreale-labs/lantern):
a change to the protocol is proposed there first, then implemented here in
every language at once.

## Questions and problems

Open an issue, saying the language, the library's version and the
specification's draft. A security flaw is not an issue: see
[SECURITY.md](SECURITY.md).

## Pull requests

- Titles and commits in [Conventional Commits](https://www.conventionalcommits.org/),
  with the language or area as scope: `feat(cpp): …`, `fix(python): …`,
  `ci(typescript): …`.
- Each language's own checks pass before pushing; its README lists them.
  The CI (`.github/workflows/ci.yml`) runs those of the parts a pull
  request touches, and sums them up in one check, `all green`: the one
  branch protection requires. A weekly run (`audit.yml`) looks up the
  advisories of every language's dependencies, whatever changed.
- The tests that start a Python harness (`LANTERN_PYTHON`) are skipped on
  your machine without it, and fail when `CI=true` (but for the CI jobs that set `LANTERN_PYTHON_OPTIONAL`, which run without Python): a run that lost its
  Python must not pass by checking nothing.
- A change of behaviour comes with its test, in every language it
  concerns; a client fix also teaches the malicious test server
  (`python/tools/hostile_server.py`, shared by every language) its case.
- Examples and tests use made-up games and names, and only reserved
  addresses (`example.org`, `192.0.2.0/24`): never a real person, game,
  server or e-mail address.
- Every file says its licence ([REUSE](https://reuse.software/)).

Pull requests are merged as one squashed commit.

## Code of conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
