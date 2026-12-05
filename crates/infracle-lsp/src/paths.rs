//! `file://` URIs and the absolute paths that name sources and key the reader.

use infracle_core::resolve::normalize_path;

/// The absolute path a `file://` URI names, with `.` and `..` folded away by the text alone.
/// `None` for any other scheme or a relative path.
pub fn uri_to_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    let path = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path.starts_with('/') {
        return None;
    }
    let path = path.split(['?', '#']).next().unwrap_or(path);
    Some(normalize_path(&percent_decode(path)))
}

/// The `file://` URI of an absolute path.
pub fn path_to_uri(path: &str) -> String {
    let mut out = String::from("file://");
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let escaped = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(b) = escaped {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uri_is_an_absolute_path_with_dots_folded() {
        assert_eq!(
            uri_to_path("file:///work/a/../b/./x.infra").as_deref(),
            Some("/work/b/x.infra")
        );
        assert_eq!(uri_to_path("untitled:Untitled-1"), None);
    }

    #[test]
    fn percent_escapes_round_trip_through_japanese_names() {
        let path = "/work/注文 系/a b.infra";
        let uri = path_to_uri(path);
        assert_eq!(
            uri,
            "file:///work/%E6%B3%A8%E6%96%87%20%E7%B3%BB/a%20b.infra"
        );
        assert_eq!(uri_to_path(&uri).as_deref(), Some(path));
    }

    #[test]
    fn a_stray_percent_is_kept() {
        assert_eq!(uri_to_path("file:///a%").as_deref(), Some("/a%"));
        assert_eq!(uri_to_path("file:///a%2").as_deref(), Some("/a%2"));
        assert_eq!(uri_to_path("file:///a%41").as_deref(), Some("/aA"));
    }
}
