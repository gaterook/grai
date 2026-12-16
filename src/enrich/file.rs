//! One-based physical lines. Never normalize the source or count CRLF twice.
use super::PART_BYTES;
use crate::files::Source;
use anyhow::{Result, ensure};
use serde_json::{Value, json};

const LINES: u32 = 3000;

pub(super) struct Parts<'a> {
    file: &'a Source,
    /// The first byte and the first line of each part.
    starts: Vec<(usize, u32)>,
    lines: u32,
    /// The first line that alone is over PART_BYTES. It forms its own part.
    pub long_line: Option<u32>,
}

/// The size of a byte in a string serde_json writes.
fn escaped(b: u8) -> usize {
    match b {
        b'"' | b'\\' | 0x08 | b'\t' | b'\n' | 0x0c | b'\r' => 2,
        0..0x20 => 6,
        _ => 1,
    }
}

impl<'a> Parts<'a> {
    /// A part ends after 3,000 lines or before the line that would take its
    /// escaped source over PART_BYTES.
    pub fn new(file: &'a Source) -> Self {
        let bytes = file.text.as_bytes();
        let ts = crate::files::typescript(&file.path);
        let mut parts = Self {
            file,
            starts: vec![(0, 1)],
            lines: 0,
            long_line: None,
        };
        let (mut part_lines, mut part_size) = (0, 2);
        let mut start = 0;
        while start < bytes.len() || parts.lines == 0 {
            let (mut end, mut size) = (start, 0);
            while let Some(&b) = bytes.get(end) {
                end += 1;
                size += escaped(b);
                if b == b'\n' || b == b'\r' && bytes.get(end) != Some(&b'\n') {
                    break;
                }
                // The TypeScript compiler counts U+2028 and U+2029 as line breaks.
                if ts && b == 0xe2 && matches!(bytes.get(end..end + 2), Some([0x80, 0xa8 | 0xa9])) {
                    size += 2;
                    end += 2;
                    break;
                }
            }
            parts.lines += 1;
            if part_lines > 0 && (part_lines == LINES || part_size + size > PART_BYTES) {
                parts.starts.push((start, parts.lines));
                (part_lines, part_size) = (0, 2);
            }
            part_lines += 1;
            part_size += size;
            if part_size > PART_BYTES && parts.long_line.is_none() {
                parts.long_line = Some(parts.lines);
            }
            start = end;
        }
        parts
    }

    pub fn count(&self) -> u32 {
        self.starts.len() as u32
    }

    pub fn part(&self, end_byte: usize) -> u32 {
        self.starts
            .partition_point(|&(pos, _)| pos < end_byte)
            .max(1) as u32
    }

    pub fn context(&self, part: u32, reuse: bool) -> Result<Value> {
        ensure!((1..=self.count()).contains(&part), "Invalid file part");
        let (start, first) = self.starts[part as usize - 1];
        let (end, last) = self
            .starts
            .get(part as usize)
            .map_or((self.file.text.len(), self.lines), |&(byte, line)| {
                (byte, line - 1)
            });
        let mut context = json!({"file":self.file.path, "part":part, "parts":self.count(),
            "start_line":first, "end_line":last});
        if reuse {
            context["reuse"] = json!(true);
        } else {
            context["source"] = json!(&self.file.text[start..end]);
        }
        Ok(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_boundaries_and_line_endings() -> Result<()> {
        for eol in ["\n", "\r", "\r\n"] {
            let text = format!("🍏{eol}").repeat(3000);
            let mut file = Source {
                path: "F.java".into(),
                text: text.clone(),
                sha256: String::new(),
                test: false,
            };
            assert_eq!(Parts::new(&file).count(), 1);
            file.text.push_str("tail");
            let parts = Parts::new(&file);
            assert_eq!(parts.count(), 2);
            assert_eq!(parts.part(text.len()), 1);
            assert_eq!(parts.part(text.len() + 1), 2);
            assert_eq!(parts.context(1, false)?["source"], text);
            assert_eq!(parts.context(2, false)?["source"], "tail");
            assert_eq!(parts.context(2, false)?["end_line"], 3001);
            assert!(parts.context(3, false).is_err());
        }
        Ok(())
    }

    fn source(text: String) -> Source {
        Source {
            path: "F.java".into(),
            text,
            sha256: String::new(),
            test: false,
        }
    }

    #[test]
    fn typescript_parts_count_unicode_line_separators() -> Result<()> {
        let mut input = source("a\u{2028}b\u{2029}c\r\nd".into());
        assert_eq!(Parts::new(&input).context(1, false)?["end_line"], 2);
        input.path = "test.ts".into();
        let context = Parts::new(&input).context(1, false)?;
        assert_eq!(context["end_line"], 4);
        assert_eq!(context["source"], input.text);
        Ok(())
    }

    #[test]
    fn parts_respect_lines_and_escaped_bytes() -> Result<()> {
        let plain = format!("{}\n", "x".repeat(60)).repeat(3000);
        let quoted = format!("{}\n", "\"\\".repeat(30)).repeat(3000);
        for (text, count) in [(plain, 6), (quoted, 12)] {
            let file = source(text);
            let parts = Parts::new(&file);
            assert_eq!(parts.count(), count);
            assert_eq!(parts.long_line, None);
            let mut next = 1;
            let mut end_byte = 0;
            for part in 1..=parts.count() {
                let context = parts.context(part, false)?;
                let body = context["source"].as_str().unwrap_or_default();
                assert!(serde_json::to_string(body)?.len() <= PART_BYTES);
                let (first, last) = (context["start_line"].as_u64(), context["end_line"].as_u64());
                assert_eq!(first, Some(next));
                let last = last.unwrap_or_default();
                assert_eq!(body.lines().count() as u64, last + 1 - next);
                assert!(last + 1 - next <= u64::from(LINES));
                end_byte += body.len();
                assert_eq!(parts.part(end_byte), part);
                next = last + 1;
            }
            assert_eq!((next, end_byte), (3001, file.text.len()));
        }
        Ok(())
    }

    #[test]
    fn long_line_is_reported() {
        let short = "int a;\n".repeat(5000);
        assert_eq!(Parts::new(&source(short)).long_line, None);
        assert_eq!(Parts::new(&source("x".repeat(1 << 20))).long_line, Some(1));
        let wide = format!(
            "{}{}\n{}",
            "a;\n".repeat(699),
            "x".repeat(40 * 1024),
            "b;\n".repeat(10)
        );
        let file = source(wide);
        let parts = Parts::new(&file);
        assert_eq!(parts.long_line, Some(700));
        // The line forms its own part between its neighbors.
        assert_eq!(parts.count(), 3);
        assert_eq!(parts.context(2, false).unwrap()["start_line"], 700);
        assert_eq!(parts.context(2, false).unwrap()["end_line"], 700);
    }
}
