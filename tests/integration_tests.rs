use std::path::Path;

#[test]
fn rules_directory_validates_all_json_files() {
    let dir = Path::new("rules");
    assert!(dir.exists(), "rules/ directory must exist");
    let mut count = 0usize;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let content = std::fs::read_to_string(&path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&content)
                .unwrap_or_else(|e| panic!("Invalid JSON in {:?}: {}", path, e));
            let arr = parsed.as_array().expect("Each rule file must contain a JSON array");
            for rule in arr {
                let pattern = rule.get("pattern").and_then(|v| v.as_str()).unwrap();
                regex::Regex::new(pattern)
                    .unwrap_or_else(|e| panic!("Invalid regex in {:?}: {}", path, e));
                count += 1;
            }
        }
    }
    assert!(count >= 8, "Expected at least 8 rules, found {}", count);
}

#[test]
fn threat_intel_json_is_valid() {
    let path = Path::new("intel/threat_intel.json");
    assert!(path.exists(), "intel/threat_intel.json must exist");
    let content = std::fs::read_to_string(path).unwrap();
    let arr: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(!arr.is_empty(), "Threat intel feed should not be empty");
}
