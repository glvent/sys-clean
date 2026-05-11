use std::path::Path;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ImageFacts {
    pub exists: bool,
    pub user_writable_location: bool,
}

pub(crate) fn analyze(path: &str) -> ImageFacts {
    if path.is_empty() {
        return ImageFacts::default();
    }
    let exists = Path::new(path).is_file();
    let user_writable_location = is_user_writable_location(path);
    ImageFacts {
        exists,
        user_writable_location,
    }
}

pub(crate) fn is_user_writable_location(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    let markers = [
        r"\appdata\local\temp\",
        r"\appdata\local\",
        r"\appdata\roaming\",
        r"\users\public\",
        r"\windows\temp\",
        r"\downloads\",
    ];
    markers.iter().any(|marker| lower.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_writable_locations_are_detected() {
        assert!(is_user_writable_location(
            r"C:\Users\Gvent\AppData\Local\Temp\setup.exe"
        ));
        assert!(is_user_writable_location(
            r"C:\Users\Gvent\Downloads\installer.exe"
        ));
        assert!(is_user_writable_location(
            r"c:/Users/Gvent/AppData/Roaming/Vendor/agent.exe"
        ));
    }

    #[test]
    fn system_locations_are_not_user_writable() {
        assert!(!is_user_writable_location(r"C:\Windows\System32\svchost.exe"));
        assert!(!is_user_writable_location(r"C:\Program Files\App\app.exe"));
    }

    #[test]
    fn analyze_for_missing_path_reports_not_exists() {
        let facts = analyze(r"Z:\does-not-exist-zzz.exe");
        assert!(!facts.exists);
    }
}
