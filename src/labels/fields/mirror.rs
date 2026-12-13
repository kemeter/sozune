use crate::labels::diagnostic::{Diagnostic, DiagnosticCode};
use crate::model::{Mirror, MirrorFraction, UNNAMED_MIRROR};
use std::collections::HashMap;

/// The settings a mirror service's labels give its mirror, beside its
/// backend: `mirrorFraction` and `mirrorMethods`. `None`, with a `W039`, when
/// one of them is unusable: the service then mirrors nothing, rather than
/// copying requests its labels do not ask for.
pub fn parse_mirror_settings(
    labels: &HashMap<String, String>,
    prefix: &str,
    name: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Mirror> {
    // A label set but blank (a deployment variable left unset, say) is
    // refused rather than read as absent: absent copies every request.
    let value = |field: &str| {
        let key = format!("{prefix}{field}");
        let raw = labels.get(&key).map(|s| s.trim().to_string());
        (key, raw)
    };
    let refuse = |key: &str, raw: &str, why: &str, diagnostics: &mut Vec<Diagnostic>| {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::W039InvalidMirror,
                format!("{why}; the service mirrors nothing"),
            )
            .with_label(key)
            .with_value(raw),
        );
    };

    // Named after its service; a service called like the name unnamed
    // mirrors are counted under is counted with them.
    let mut mirror = Mirror {
        name: Some(name.to_string()).filter(|n| n != UNNAMED_MIRROR),
        ..Mirror::default()
    };

    // Each label is checked as soon as it is read, so the diagnostic names
    // the one at fault.
    let (key, raw) = value("mirrorFraction");
    if let Some(raw) = raw {
        if raw.is_empty() {
            refuse(&key, &raw, "the label is empty", diagnostics);
            return None;
        }
        let parsed = raw.split_once('/').and_then(|(n, d)| {
            Some(MirrorFraction {
                numerator: n.trim().parse().ok()?,
                denominator: d.trim().parse().ok()?,
            })
        });
        mirror.fraction = parsed;
        let problem = match parsed {
            Some(_) => mirror.problem(),
            None => Some("not a fraction `N/D`".to_string()),
        };
        if let Some(problem) = problem {
            refuse(&key, &raw, &problem, diagnostics);
            return None;
        }
    }

    let (key, raw) = value("mirrorMethods");
    if let Some(raw) = raw {
        if raw.is_empty() {
            refuse(&key, &raw, "the label is empty", diagnostics);
            return None;
        }
        mirror.methods = Some(
            raw.split(',')
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .collect(),
        );
        if let Some(problem) = mirror.problem() {
            refuse(&key, &raw, &problem, diagnostics);
            return None;
        }
    }
    Some(mirror)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(pairs: &[(&str, &str)]) -> (Option<Mirror>, Vec<Diagnostic>) {
        let labels = pairs
            .iter()
            .map(|(k, v)| (format!("sozune.http.next.{k}"), (*v).to_string()))
            .collect();
        let mut diagnostics = Vec::new();
        let mirror = parse_mirror_settings(&labels, "sozune.http.next.", "next", &mut diagnostics);
        (mirror, diagnostics)
    }

    #[test]
    fn no_label_copies_every_request() {
        let (mirror, diagnostics) = parse(&[]);
        let mirror = mirror.unwrap();
        assert_eq!(mirror.name.as_deref(), Some("next"));
        assert_eq!(mirror.fraction, None);
        assert_eq!(mirror.methods, None);
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn fraction_and_methods_are_read() {
        let (mirror, diagnostics) =
            parse(&[("mirrorFraction", "1/10"), ("mirrorMethods", "get, head")]);
        let mirror = mirror.unwrap();
        assert_eq!(
            mirror.fraction,
            Some(MirrorFraction {
                numerator: 1,
                denominator: 10
            })
        );
        assert_eq!(
            mirror.methods,
            Some(vec!["GET".to_string(), "HEAD".to_string()])
        );
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn an_unusable_label_mirrors_nothing() {
        for (field, value) in [
            ("mirrorFraction", "half"),
            ("mirrorFraction", "1/0"),
            ("mirrorFraction", "3/2"),
            ("mirrorMethods", "GET,FETCH"),
            ("mirrorMethods", ","),
            // Blank, as an unset deployment variable leaves it: refused,
            // not read as absent, which would copy every request.
            ("mirrorFraction", ""),
            ("mirrorMethods", "  "),
        ] {
            let (mirror, diagnostics) = parse(&[(field, value)]);
            assert!(mirror.is_none(), "{field}={value}");
            assert_eq!(diagnostics.len(), 1, "{field}={value}");
            assert_eq!(diagnostics[0].code, DiagnosticCode::W039InvalidMirror);
            assert_eq!(
                diagnostics[0].label.as_deref(),
                Some(format!("sozune.http.next.{field}").as_str())
            );
        }
    }

    /// A service called `unnamed` mirrors as it did before mirrors had
    /// names: counted with the unnamed ones.
    #[test]
    fn a_service_called_unnamed_still_mirrors() {
        let mut diagnostics = Vec::new();
        let mirror = parse_mirror_settings(
            &HashMap::new(),
            "sozune.http.unnamed.",
            UNNAMED_MIRROR,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(mirror.name, None);
        assert!(diagnostics.is_empty());
    }
}
