# Port `findAllUrls` to Rust

`findAllUrls` (`src/main/java/kz/ncanode/util/Util.java:157`) took 49% of `./gradlew test --tests kz.ncanode.unit.util.UtilFindAllUrlsTest --rerun`. Port it, and only it, in `src/port.rs` of this crate (/Users/malikyantizhanov/.gemini/antigravity/worktrees/NCANode/port_rust_anything/rust/find-all-urls-rs). The bindings, the recorded cases and `rust-anything.json` are generated: leave them as they are.

## Rules

- Match the original exactly on every recorded case in `cases.jsonl`: values, errors and their messages, edge cases (empty input, Unicode, large numbers). Read the original first; port its behavior, not a cleaner idea of it.
- No `unwrap`, `expect` or `panic!` outside tests; no `unsafe` without a `// SAFETY:` comment.
- Keep helpers private; only the unit's functions are `pub`.
         - Do not create or edit `known-diffs.jsonl`, `Cargo.toml`, `build.rs`, `src/lib.rs` or the recording: a difference accepted there is not a port, and `go` does not switch a unit on over one.
- Never hard-code recorded outputs or weaken tests; gate checks both.

## Loop

```sh
rust-anything build .
rust-anything diff .     # every recorded case must match
rust-anything gate .     # fmt, clippy, tests, unsafe, API, diff
```

Done when `diff` matches every case and `gate` passes. Do not switch the port on; `rust-anything go` does that once both pass.
