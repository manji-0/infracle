//! The one place that turns byte offsets into LSP positions and back.
//!
//! A position is a line and a count of code units in that line. The unit is the encoding the
//! client and the server agreed on: UTF-16 by default, UTF-8 (bytes) if the client offers it.

use lsp_types::{Position, PositionEncodingKind, Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf16,
}

impl Encoding {
    /// `utf-8` if the client lists it, else the UTF-16 every client supports.
    pub fn choose(offered: &[PositionEncodingKind]) -> Encoding {
        if offered.contains(&PositionEncodingKind::UTF8) {
            Encoding::Utf8
        } else {
            Encoding::Utf16
        }
    }

    pub fn kind(self) -> PositionEncodingKind {
        match self {
            Encoding::Utf8 => PositionEncodingKind::UTF8,
            Encoding::Utf16 => PositionEncodingKind::UTF16,
        }
    }

    fn units(self, c: char) -> usize {
        match self {
            Encoding::Utf8 => c.len_utf8(),
            Encoding::Utf16 => c.len_utf16(),
        }
    }
}

/// The line starts of one text.
pub struct LineIndex<'a> {
    text: &'a str,
    starts: Vec<usize>,
    encoding: Encoding,
}

impl<'a> LineIndex<'a> {
    pub fn new(text: &'a str, encoding: Encoding) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        LineIndex {
            text,
            starts,
            encoding,
        }
    }

    /// The text of line `line` without its line break.
    fn line(&self, line: usize) -> &'a str {
        let start = self.starts[line];
        let end = self
            .starts
            .get(line + 1)
            .copied()
            .unwrap_or(self.text.len());
        let text = &self.text[start..end];
        let text = text.strip_suffix('\n').unwrap_or(text);
        text.strip_suffix('\r').unwrap_or(text)
    }

    /// The position of byte `offset`. An offset past the end is the end of the text, and one
    /// inside a character is the start of that character.
    pub fn position(&self, offset: usize) -> Position {
        let mut offset = offset.min(self.text.len());
        while !self.text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = self.starts.partition_point(|&s| s <= offset) - 1;
        let character = self.text[self.starts[line]..offset]
            .chars()
            .map(|c| self.encoding.units(c))
            .sum::<usize>();
        Position::new(line as u32, character as u32)
    }

    /// The byte offset of a position. A line past the end is the end of the text, and a column
    /// past the end of its line, or inside a character, is clamped to the line's end or to the
    /// start of that character.
    pub fn offset(&self, position: Position) -> usize {
        let line = position.line as usize;
        if line >= self.starts.len() {
            return self.text.len();
        }
        let text = self.line(line);
        let mut units = 0;
        for (i, c) in text.char_indices() {
            let next = units + self.encoding.units(c);
            if next > position.character as usize {
                return self.starts[line] + i;
            }
            units = next;
        }
        self.starts[line] + text.len()
    }

    pub fn range(&self, start: usize, end: usize) -> Range {
        Range::new(self.position(start), self.position(end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `注` and `文` take 3 bytes and 1 UTF-16 unit each; `😀` takes 4 bytes and 2 units.
    const TEXT: &str = "const 注文: Zone = { label: \"注文😀\" }\nx\r\nlast";

    fn after(needle: &str) -> usize {
        TEXT.find(needle).unwrap() + needle.len()
    }

    #[test]
    fn utf16_counts_a_japanese_character_as_one_unit() {
        let index = LineIndex::new(TEXT, Encoding::Utf16);
        assert_eq!(index.position(after("const 注文")), Position::new(0, 8));
        assert_eq!(index.position(after("\"注文")), Position::new(0, 29));
        assert_eq!(index.position(after("😀")), Position::new(0, 31));
        assert_eq!(index.position(after("label")), Position::new(0, 24));
    }

    #[test]
    fn utf8_counts_bytes() {
        let index = LineIndex::new(TEXT, Encoding::Utf8);
        assert_eq!(index.position(after("const 注文")), Position::new(0, 12));
        assert_eq!(index.position(after("label")), Position::new(0, 28));
        assert_eq!(index.position(after("😀")), Position::new(0, 41));
    }

    #[test]
    fn a_position_is_the_inverse_of_an_offset_on_every_boundary() {
        for encoding in [Encoding::Utf8, Encoding::Utf16] {
            let index = LineIndex::new(TEXT, encoding);
            // The `\n` of `\r\n` is inside the line break, which no position reaches.
            let breaks = TEXT.find("\r\n").unwrap() + 1;
            for (offset, _) in TEXT.char_indices().chain([(TEXT.len(), ' ')]) {
                if offset == breaks {
                    continue;
                }
                assert_eq!(index.offset(index.position(offset)), offset, "{encoding:?}");
            }
        }
    }

    #[test]
    fn later_lines_and_line_breaks() {
        let index = LineIndex::new(TEXT, Encoding::Utf16);
        assert_eq!(index.position(after("x\r\nla")), Position::new(2, 2));
        // The column of `\r` and beyond is the end of line 1.
        assert_eq!(
            index.offset(Position::new(1, 5)),
            TEXT.find("\r\nlast").unwrap()
        );
        assert_eq!(index.offset(Position::new(9, 0)), TEXT.len());
    }

    #[test]
    fn a_column_inside_a_character_is_the_start_of_it() {
        let emoji = TEXT.find('😀').unwrap();
        let utf16 = LineIndex::new(TEXT, Encoding::Utf16);
        assert_eq!(utf16.offset(Position::new(0, 30)), emoji);
        let utf8 = LineIndex::new(TEXT, Encoding::Utf8);
        assert_eq!(utf8.offset(Position::new(0, 35)), TEXT.rfind('文').unwrap());
    }

    #[test]
    fn the_client_picks_utf8_only_if_it_offers_it() {
        assert_eq!(Encoding::choose(&[]), Encoding::Utf16);
        let both = [PositionEncodingKind::UTF16, PositionEncodingKind::UTF8];
        assert_eq!(Encoding::choose(&both), Encoding::Utf8);
    }
}
