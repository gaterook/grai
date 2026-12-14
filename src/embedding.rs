//! Optional offline sentence embeddings. Cache identity includes the local
//! model revision, dimension and normalization version. No project authority
//! or file access is needed here.
#[cfg(target_os = "macos")]
mod apple {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    #[derive(Clone, Copy)]
    struct Model {
        revision: usize,
        dimension: usize,
    }

    unsafe extern "C" {
        fn grai_sentence_embedding(
            lang: *const u8,
            lang_len: usize,
            text: *const u8,
            text_len: usize,
            output: *mut f32,
            capacity: usize,
            revision: *mut usize,
        ) -> usize;
    }

    fn run(language: &str, text: &str, buffer: &mut [f32], revision: &mut usize) -> usize {
        let output = if buffer.is_empty() {
            std::ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        // SAFETY: The bridge copies both UTF-8 inputs synchronously. A null
        // output requests metadata only. The native dimension must equal
        // buffer.len() before writing. No pointers survive this call.
        unsafe {
            grai_sentence_embedding(
                language.as_ptr(),
                language.len(),
                text.as_ptr(),
                text.len(),
                output,
                buffer.len(),
                revision,
            )
        }
    }

    fn resolve(language: &str) -> Option<Model> {
        if !(2..=3).contains(&language.len()) || !language.bytes().all(|c| c.is_ascii_lowercase()) {
            return None;
        }
        // Cache absent languages too. Never hold this lock during inference.
        static MODELS: LazyLock<Mutex<HashMap<String, Option<Model>>>> =
            LazyLock::new(|| Mutex::new(HashMap::new()));
        let mut models = MODELS.lock().ok()?;
        if let Some(info) = models.get(language) {
            return *info;
        }
        let mut revision = 0;
        let dimension = run(language, "", &mut [], &mut revision);
        let info = (revision > 0 && (1..=4096).contains(&dimension)).then_some(Model {
            revision,
            dimension,
        });
        models.insert(language.to_owned(), info);
        info
    }

    pub(super) fn model(language: &str) -> Option<String> {
        let Model {
            revision,
            dimension,
        } = resolve(language)?;
        Some(format!(
            "apple-sentence-v1:{language}:r{revision}:d{dimension}"
        ))
    }

    pub(super) fn vector(language: &str, text: &str) -> Option<Vec<f32>> {
        let Model {
            mut revision,
            dimension,
        } = resolve(language)?;
        let mut values = vec![0.; dimension];
        (run(language, text, &mut values, &mut revision) == dimension).then_some(values)
    }

    #[test]
    fn native_bridge_checks_capacity_and_revision_before_writing() {
        let Some(info) = resolve("en") else {
            return;
        };
        let mut values = vec![17.; info.dimension + 1];
        let mut revision = info.revision;
        assert_eq!(
            run("en", "A short sentence.", &mut values, &mut revision),
            0
        );
        values.pop();
        let mut wrong_revision = info.revision.wrapping_add(1);
        assert_eq!(
            run("en", "A short sentence.", &mut values, &mut wrong_revision),
            0
        );
        assert!(values.iter().all(|&x| x == 17.));
    }
}

#[cfg(not(target_os = "macos"))]
mod apple {
    pub(super) fn model(_: &str) -> Option<String> {
        None
    }
    pub(super) fn vector(_: &str, _: &str) -> Option<Vec<f32>> {
        None
    }
}

pub(crate) fn model(language: &str) -> Option<String> {
    apple::model(language)
}

pub(crate) fn encode(language: &str, text: &str) -> Option<Vec<f32>> {
    if text.len() > 64 * 1024 || text.contains('\0') {
        return None;
    }
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    normalize(apple::vector(language, text)?)
}

fn normalize(mut values: Vec<f32>) -> Option<Vec<f32>> {
    let norm = values
        .iter()
        .map(|&x| f64::from(x).powi(2))
        .sum::<f64>()
        .sqrt();
    if !norm.is_finite() || norm == 0. {
        return None;
    }
    for x in &mut values {
        *x = (f64::from(*x) / norm) as f32;
    }
    Some(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_inputs_and_unavailable_languages_return_none() {
        for lang in ["", "e", "EN", "en-US", "en\0", "zzz"] {
            assert!(model(lang).is_none());
            assert!(encode(lang, "test").is_none());
        }
        for text in ["", " \n", "a\0b", &"a".repeat(65_537)] {
            assert!(encode("en", text).is_none());
        }
    }

    #[test]
    fn normalize_rejects_invalid_vectors_and_handles_extreme_floats() {
        for values in [vec![], vec![0.], vec![f32::NAN], vec![f32::INFINITY]] {
            assert!(normalize(values).is_none());
        }
        assert_eq!(normalize(vec![3., 4.]), Some(vec![0.6, 0.8]));
        assert_eq!(normalize(vec![-f32::MAX]), Some(vec![-1.]));
        assert_eq!(normalize(vec![f32::from_bits(1)]), Some(vec![1.]));
    }

    #[test]
    fn local_model_is_consistent_across_workers_when_available() {
        let sentence = "Rejects an edit when the document version changes.";
        let Some(id) = model("en") else {
            assert!(encode("en", sentence).is_none());
            return;
        };
        let vector = encode("en", sentence).unwrap();
        assert!(id.starts_with("apple-sentence-v1:en:r"));
        assert!(id.ends_with(&format!(":d{}", vector.len())));
        assert!((vector.iter().map(|x| x * x).sum::<f32>() - 1.).abs() < 1e-5);
        let jobs = (0..5)
            .map(|_| std::thread::spawn(move || encode("en", sentence)))
            .collect::<Vec<_>>();
        for job in jobs {
            let other = job.join().unwrap().unwrap();
            assert_eq!(vector.len(), other.len());
            let similarity = vector.iter().zip(other).map(|(x, y)| x * y).sum::<f32>();
            assert!(similarity > 0.999);
        }
    }
}
