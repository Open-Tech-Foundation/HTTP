# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- The specification, decisions and plan for the project.
- The workspace, its lint policy, the `tsr` tasks, the dependency gate and CI.
- `otf-http-proto`: HTTP/1.1, HTTP/2 (HPACK) and WebSocket as state machines with
  no I/O and no dependencies, moved from ES-Runtime's `es-runtime-http` with its
  history. Only the crate's name changed.
- The llhttp and hpack-test-case corpora and RFC 7541's vectors, with tasks that
  run the whole HPACK corpus and check the generated tables against the RFC.
- Fuzz targets for every parser, moved from ES-Runtime. Each reports how many of
  its inputs reach what it tests, and fails under 20%; five now also write
  well-formed messages, since blind mutation rarely got past the first check.
- `tsr deny` checks what ships apart from what only tests and fuzz targets use,
  so a test-only crate cannot reach a published one.
