//! One-based physical Java lines. Never normalize the source or count CRLF twice.
use crate::files::Source;
use anyhow::{Result, ensure};
use serde_json::{Value, json};

const LINES: u32 = 3000;

pub(super) struct Parts<'a> {
    file: &'a Source,
    starts: Vec<usize>,
    lines: u32,
}

impl<'a> Parts<'a> {
    pub fn new(file: &'a Source) -> Self {
        let bytes = file.text.as_bytes();
        let mut starts = vec![0];
        let mut lines = 1;
        for (i, &b) in bytes.iter().enumerate() {
            if i + 1 == bytes.len() {
                break;
            }
            if b == b'\n' || b == b'\r' && bytes[i + 1] != b'\n' {
                if lines % LINES == 0 {
                    starts.push(i + 1);
                }
                lines += 1;
            }
        }
        Self {
            file,
            starts,
            lines,
        }
    }

    pub fn count(&self) -> u32 {
        self.starts.len() as u32
    }

    pub fn part(&self, end_byte: usize) -> u32 {
        self.starts.partition_point(|&pos| pos < end_byte).max(1) as u32
    }

    pub fn context(&self, part: u32, reuse: bool) -> Result<Value> {
        ensure!((1..=self.count()).contains(&part), "Invalid file part");
        let mut context = json!({"file":self.file.path, "part":part, "parts":self.count(),
            "start_line":(part-1)*LINES+1, "end_line":(part*LINES).min(self.lines)});
        if reuse {
            context["reuse"] = json!(true);
        } else {
            let start = self.starts[part as usize - 1];
            let end = self
                .starts
                .get(part as usize)
                .copied()
                .unwrap_or(self.file.text.len());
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
}
