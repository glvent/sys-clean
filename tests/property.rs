use proptest::prelude::*;
use sys_clean::{CandidateCategory, Exclusions, RiskTier, analyze_path};

const MB: u64 = 1024 * 1024;

fn segment_strategy() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_-]{0,8}".prop_filter("non-classifier", |segment| {
        let lower = segment.to_ascii_lowercase();
        !matches!(
            lower.as_str(),
            "temp" | "tmp" | "cache" | "caches" | "log" | "logs" | "crashdumps"
        )
    })
}

fn neutral_extension() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("txt".to_string()),
        Just("dat".to_string()),
        Just("bin".to_string()),
        Just("md".to_string()),
        Just("ini".to_string()),
        Just("json".to_string()),
    ]
}

proptest! {
    #[test]
    fn analyze_path_classifies_temp(
        prefix in segment_strategy(),
        suffix in segment_strategy(),
        ext in neutral_extension(),
        size_mb in 1u64..50u64,
    ) {
        let path = format!("C:/Users/Gvent/{prefix}/Temp/{suffix}.{ext}");
        let candidate = analyze_path(&path, size_mb * MB, None, None)
            .expect("temp paths should always classify");
        prop_assert_eq!(candidate.category, CandidateCategory::TempOrCache);
        prop_assert_eq!(candidate.risk_tier, RiskTier::LowRiskCleanup);
    }

    #[test]
    fn analyze_path_returns_none_for_small_unknown(
        seg_a in segment_strategy(),
        seg_b in segment_strategy(),
        ext in neutral_extension(),
        size_mb in 0u64..511u64,
    ) {
        let path = format!("C:/Users/Gvent/{seg_a}/{seg_b}/file.{ext}");
        prop_assert!(analyze_path(&path, size_mb * MB, None, None).is_none());
    }
}

proptest! {
    #[test]
    fn exclusions_match_their_own_patterns(patterns in proptest::collection::vec(
        "[A-Za-z0-9_-]{1,8}",
        1..6,
    )) {
        let prefixed: Vec<String> = patterns
            .iter()
            .map(|name| format!(r"C:\fixture\{name}"))
            .collect();
        let exclusions = Exclusions::new(prefixed.clone());
        for pattern in &prefixed {
            prop_assert!(
                exclusions.is_excluded(pattern),
                "pattern {pattern} should match itself",
            );
        }
    }

    #[test]
    fn exclusions_match_descendants(
        root in "[A-Za-z0-9_-]{1,8}",
        leaf in "[A-Za-z0-9_-]{1,12}",
    ) {
        let pattern = format!(r"C:\fixture\{root}");
        let descendant = format!(r"C:\fixture\{root}\sub\{leaf}.bin");
        let exclusions = Exclusions::new(vec![pattern.clone()]);
        prop_assert!(
            exclusions.is_excluded(&descendant),
            "pattern {pattern} should match descendant {descendant}",
        );
    }
}
