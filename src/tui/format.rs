use std::time::Duration;

pub(crate) fn format_count(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

pub(crate) fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if secs < 1.0 {
        format!("{}ms", d.as_millis())
    } else if secs < 60.0 {
        format!("{secs:.1}s")
    } else {
        let mins = (secs / 60.0).floor() as u64;
        let rem = secs - (mins as f64) * 60.0;
        format!("{mins}m{rem:.0}s")
    }
}

pub(crate) fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub(crate) fn shorten_path(path: &str, budget: usize) -> String {
    let char_count = path.chars().count();
    if char_count <= budget {
        return path.to_string();
    }
    if budget == 0 {
        return String::new();
    }
    if budget < 4 {
        return path.chars().take(budget).collect();
    }

    let inner = budget - 1;
    let suffix_len = (inner * 3) / 5;
    let prefix_len = inner - suffix_len;

    let prefix: String = path.chars().take(prefix_len).collect();
    let suffix: String = path
        .chars()
        .skip(char_count.saturating_sub(suffix_len))
        .collect();
    format!("{prefix}\u{2026}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn shorten_path_respects_width_budget() {
        let short = "C:\\short\\path";
        assert_eq!(shorten_path(short, 100), short);

        let long = "C:\\Users\\Gvent\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.IE5\\file.tmp";
        let out = shorten_path(long, 30);
        assert!(
            out.chars().count() <= 30,
            "expected <=30 chars, got {} in {out}",
            out.chars().count()
        );
        assert!(out.contains('\u{2026}'), "missing ellipsis in {out}");

        let tiny = shorten_path(long, 4);
        assert!(tiny.chars().count() <= 4);

        assert_eq!(shorten_path(long, 0), "");
    }

    proptest! {
        #[test]
        fn shorten_path_invariants(
            path in proptest::string::string_regex("[A-Za-z0-9_/\\\\.:-]{0,200}").unwrap(),
            budget in 0usize..200usize,
        ) {
            let out = shorten_path(&path, budget);
            let original_chars = path.chars().count();
            let out_chars = out.chars().count();

            prop_assert!(
                out_chars <= budget.max(original_chars),
                "len {out_chars} exceeds max(budget={budget}, original={original_chars})",
            );

            if original_chars <= budget {
                prop_assert_eq!(out.as_str(), path.as_str());
            } else if budget >= 4 {
                prop_assert!(
                    out.contains('\u{2026}'),
                    "expected ellipsis in truncated output {out:?} for budget {budget}",
                );
                prop_assert!(out_chars <= budget);
            }
        }

        #[test]
        fn format_count_round_trips(n in any::<u64>()) {
            let formatted = format_count(n);
            prop_assert_eq!(formatted.replace(',', ""), n.to_string());
        }
    }
}
