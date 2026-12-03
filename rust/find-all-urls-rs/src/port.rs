//! The Rust port of `src/main/java/kz/ncanode/util/Util.java`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

fn match_scheme_start(bytes: &[u8], colon: usize, min_start: usize) -> Option<usize> {
    if colon >= min_start + 4 && bytes[colon - 4..colon].eq_ignore_ascii_case(b"http") {
        Some(colon - 4)
    } else if colon >= min_start + 5 && bytes[colon - 5..colon].eq_ignore_ascii_case(b"https") {
        Some(colon - 5)
    } else {
        None
    }
}

/// Port of `findAllUrls` (`src/main/java/kz/ncanode/util/Util.java:157`).
pub fn find_all_urls(str: String) -> Result<Vec<String>, String> {
    let bytes = str.as_bytes();
    let mut urls = Vec::new();
    let mut min_start = 0;
    let mut colon_search = 4;

    while let Some(rel_colon) = bytes
        .get(colon_search..)
        .and_then(|s| s.iter().position(|&b| b == b':'))
    {
        let colon = colon_search + rel_colon;
        if bytes.get(colon..colon + 3) != Some(b"://") {
            colon_search = colon + 1;
            continue;
        }
        let after_scheme = colon + 3;
        if let Some(start) = match_scheme_start(bytes, colon, min_start) {
            let tail = bytes.get(after_scheme..).unwrap_or_default();
            let rel_end = tail.iter().position(|&b| b == b' ').unwrap_or(tail.len());
            let end = after_scheme + rel_end;
            if end > after_scheme
                && let Some(matched) = str.get(start..end)
            {
                urls.push(matched.to_owned());
            }
            min_start = end + 1;
        } else {
            min_start = after_scheme;
        }
        colon_search = min_start + 4;
    }

    Ok(urls)
}

#[cfg(test)]
mod tests {
    use super::find_all_urls;

    #[test]
    fn extracts_http_and_https_case_insensitively() {
        let input = "see http://a.kz/x and HTTPS://b.kz/y plus HttpS://c.kz".to_owned();
        assert_eq!(
            find_all_urls(input),
            Ok(vec![
                "http://a.kz/x".to_owned(),
                "HTTPS://b.kz/y".to_owned(),
                "HttpS://c.kz".to_owned(),
            ])
        );
    }

    #[test]
    fn ignores_bare_scheme_and_non_http_schemes() {
        let input = "http:// https:// ftp://files.kz a:http://ok.kz".to_owned();
        assert_eq!(find_all_urls(input), Ok(vec!["http://ok.kz".to_owned()]));
    }

    #[test]
    fn matches_java_space_only_delimiter_and_ascii_case_folding() {
        let input = "http://a\tb\nc http\u{017f}://nope \u{212a}http://k.kz/😀".to_owned();
        assert_eq!(
            find_all_urls(input),
            Ok(vec![
                "http://a\tb\nc".to_owned(),
                "http://k.kz/😀".to_owned()
            ])
        );
    }

    #[test]
    fn handles_empty_and_overlapping_prefixes() {
        assert_eq!(find_all_urls(String::new()), Ok(Vec::new()));
        assert_eq!(
            find_all_urls("xxxx://http://http://nested.kz end".to_owned()),
            Ok(vec!["http://http://nested.kz".to_owned()])
        );
    }
}
