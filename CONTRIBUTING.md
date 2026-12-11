# Contributing

- Add or update a core by a pull request that changes `cores/<id>.toml` only (how: README, "Publish a core"). The checks run on it; Alex reviews and merges.
- A trusted maintainer (a table in `maintainers.toml`) may sign the entry; a signed pull request that changes only his cores merges by itself.
- The registry holds text. No `.cor`, `.txu`, `.cfw`, `.ue2`, ROM or disk image: the file is a release asset of the core's own repository.
- A ROM `fetch` in an install hook may name only a host of `free-sources.toml`.
- Changes to `tools/`, `tests/`, `.github/`, `maintainers.toml`, `free-sources.toml` and every `host-*` entry are Alex's. Run `python3 -I -m unittest` first.
