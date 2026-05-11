use globset::{Glob, GlobSetBuilder};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Exclusions {
    patterns: Vec<String>,
}

impl Exclusions {
    pub fn new(patterns: Vec<String>) -> Self {
        Self { patterns }
    }

    pub fn is_excluded(&self, path: impl AsRef<str>) -> bool {
        let normalized_path = normalize_path_text(path.as_ref());
        self.patterns
            .iter()
            .map(|pattern| normalize_path_text(pattern))
            .any(|pattern| {
                normalized_path == pattern
                    || normalized_path.starts_with(&format!("{pattern}/"))
                    || glob_excludes_path(&pattern, &normalized_path)
            })
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn extend(&mut self, patterns: impl IntoIterator<Item = String>) {
        self.patterns.extend(patterns);
    }
}

pub fn default_exclusions() -> Exclusions {
    Exclusions::new(vec![
        r"C:\Windows".into(),
        r"C:\Program Files".into(),
        r"C:\Program Files (x86)".into(),
        r"C:\System Volume Information".into(),
        r"C:\Recovery".into(),
        r"C:\$Windows.~BT".into(),
        r"C:\$WinREAgent".into(),
        r"C:\Config.Msi".into(),
        r"C:\Windows.old\Windows".into(),
    ])
}

pub(crate) fn normalize_path_text(path: &str) -> String {
    path.replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn glob_excludes_path(pattern: &str, normalized_path: &str) -> bool {
    if !pattern.contains(['*', '?', '[', ']']) {
        return false;
    }

    let mut builder = GlobSetBuilder::new();
    let exact = Glob::new(pattern);
    let descendants = Glob::new(&format!("{pattern}/**"));
    match (exact, descendants) {
        (Ok(exact), Ok(descendants)) => {
            builder.add(exact);
            builder.add(descendants);
            builder
                .build()
                .map(|set| set.is_match(normalized_path))
                .unwrap_or(false)
        }
        _ => false,
    }
}
