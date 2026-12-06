use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId(pub u32);

/// A byte range in one source file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn to(self, other: Span) -> Span {
        Span {
            file: self.file,
            start: self.start,
            end: other.end.max(self.end),
        }
    }
}

/// A 1-based line and column, with the column counted in characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    pub path: String,
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.path, self.line, self.col)
    }
}

struct SourceFile {
    path: String,
    text: String,
    line_starts: Vec<usize>,
}

#[derive(Default)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

impl SourceMap {
    pub fn add(&mut self, path: impl Into<String>, text: String) -> FileId {
        let mut line_starts = vec![0];
        line_starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        self.files.push(SourceFile {
            path: path.into(),
            text,
            line_starts,
        });
        FileId((self.files.len() - 1) as u32)
    }

    pub fn text(&self, file: FileId) -> &str {
        &self.files[file.0 as usize].text
    }

    /// Whether a file was added under exactly this path.
    pub fn has_path(&self, path: &str) -> bool {
        self.files.iter().any(|f| f.path == path)
    }

    /// The file added under exactly this path.
    pub fn file_id(&self, path: &str) -> Option<FileId> {
        self.files
            .iter()
            .position(|f| f.path == path)
            .map(|i| FileId(i as u32))
    }

    pub fn path(&self, file: FileId) -> &str {
        &self.files[file.0 as usize].path
    }

    /// Names a file by another path of the same file.
    pub fn set_path(&mut self, file: FileId, path: String) {
        self.files[file.0 as usize].path = path;
    }

    /// Every file, in the order it was added.
    pub fn files(&self) -> impl Iterator<Item = (FileId, &str)> {
        self.files
            .iter()
            .enumerate()
            .map(|(i, f)| (FileId(i as u32), f.path.as_str()))
    }

    pub fn location(&self, span: Span) -> Location {
        let file = &self.files[span.file.0 as usize];
        let start = span.start as usize;
        let line = file.line_starts.partition_point(|&s| s <= start) - 1;
        let col = file.text[file.line_starts[line]..start].chars().count() + 1;
        Location {
            path: file.path.clone(),
            line: line + 1,
            col,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_counts_characters_not_bytes() {
        let mut map = SourceMap::default();
        let id = map.add("a.infra", "x\n注文 y".to_string());
        let span = Span {
            file: id,
            start: "x\n注文 ".len() as u32,
            end: 0,
        };
        let loc = map.location(span);
        assert_eq!((loc.line, loc.col), (2, 4));
    }
}
