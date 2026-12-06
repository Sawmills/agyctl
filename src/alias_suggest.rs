//! Typo suggestion engine for unknown profile or server account aliases.

/// Suggest up to 3 closest known aliases using Levenshtein edit distance.
pub fn suggest_aliases(unknown: &str, candidates: &[String]) -> Vec<String> {
    let query = unknown.to_ascii_lowercase();
    let max_dist = (query.len() / 2).clamp(2, 4);

    let mut scored: Vec<(usize, &String)> = candidates
        .iter()
        .filter_map(|cand| {
            let lower = cand.to_ascii_lowercase();
            if lower.contains(&query) || query.contains(&lower) {
                return Some((0, cand));
            }
            let d = levenshtein(&query, &lower);
            (d <= max_dist).then_some((d, cand))
        })
        .collect();

    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    scored.into_iter().take(3).map(|(_, s)| s.clone()).collect()
}

pub fn format_unknown_alias(unknown: &str, candidates: &[String]) -> String {
    let suggestions = suggest_aliases(unknown, candidates);
    if suggestions.is_empty() {
        format!("unknown alias `{unknown}` (run `agyctl list` to see available accounts)")
    } else {
        format!(
            "unknown alias `{unknown}`; did you mean: {}?",
            suggestions.join(", ")
        )
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];

    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}
