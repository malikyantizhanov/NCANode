## `find-all-urls-rs` in Rust

![find-all-urls-rs report card](card.svg)

| | |
| --- | --- |
| Unit | `src/main/java/kz/ncanode/util/Util.java` (Java) |
| Comparison | exact |
| Recorded cases matched | 230 / 230 |
| Speedup, call included | 1.2x (geometric mean) |
| Fallback to the original | 0.0% (0 of 230 recorded cases) |
| Switched on | not switched by `enable` |
| End state | not chosen |

| Function | Cases | Original per call | Rust per call | Speedup |
| --- | ---: | ---: | ---: | ---: |
| `findAllUrls` | 230 | 961 ns | 804 ns | 1.2x |

### Kept in Java

| Export | Where | Reason |
| --- | --- | --- |
| `sha1` | `src/main/java/kz/ncanode/util/Util.java:28` | reads app state ('MessageDigest.getInstance') |
| `bytesToHex` | `src/main/java/kz/ncanode/util/Util.java:46` | not hot in the profiled run; 'go' ports one function |
| `createNewUrl` | `src/main/java/kz/ncanode/util/Util.java:58` | uses the class 'Logger' |
| `urlMap` | `src/main/java/kz/ncanode/util/Util.java:67` | uses the class 'Logger' |
| `byteToASN1` | `src/main/java/kz/ncanode/util/Util.java:81` | uses the class 'DERObject' |
| `getDigestAlgorithmOidBYSignAlgorithmOid` | `src/main/java/kz/ncanode/util/Util.java:88` | not hot in the profiled run; 'go' ports one function |
| `readEntityBounded` | `src/main/java/kz/ncanode/util/Util.java:115` | uses the class 'HttpEntity' |
| `copyEntityBounded` | `src/main/java/kz/ncanode/util/Util.java:135` | uses the class 'HttpEntity' |

Measured with `rust-anything report` on Apple M5 Pro, 18 cores, macOS: `diff` replays every recorded case, `bench` times them on both sides as callers call them. Reproduce: `rust-anything diff` and `rust-anything bench` in the crate folder.
