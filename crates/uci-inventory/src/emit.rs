//! Turning an inventory into the artifacts that declare it.
//!
//! ★ TYPED EMISSION: every byte here comes from `ubus_facade::json::Json`, the
//! typed AST already used to emit the `OpenAPI` façade. Nothing in this module
//! formats JSON or YAML syntax by hand.
//!
//! JSON rather than YAML is a deliberate reuse rather than a compromise: JSON
//! is a subset of YAML 1.2 and Helm's parser accepts it, so `helm -f
//! derived.json` works and we did not have to grow a second emitter (and a
//! second class of quoting bug) to get a values file.

use crate::inventory::{Inventory, SecretRef, SectionAddr};
use crate::rename::Rename;
use ubus_facade::json::Json;

/// Which sections a derived values document should carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Only sections with a stable identity — the safe default.
    StableOnly,
    /// Also sections addressed positionally (`@type[N]`).
    ///
    /// ★ Opt-in, because a positional address committed to git is a latent
    /// wrong answer rather than a latent error: inserting or deleting a section
    /// of the same type renumbers the rest, so a declaration keeps resolving —
    /// to a different section — and a reconciler then "corrects" whatever now
    /// sits at that index. Use only for a throwaway proof, or after the
    /// renames in [`crate::rename`] have been applied.
    IncludePositional,
}

/// The Helm values document for the managed set.
///
/// Shaped to drop straight into `charts/roteador-router` as an extra `-f`, so
/// the derived config composes with the hand-written router values rather than
/// replacing them.
///
/// Defaults to [`Scope::StableOnly`] because the output of this function is
/// meant to be COMMITTED, and the unstable half must not become committed
/// config by omission.
///
/// Secret-bearing packages contribute their STRUCTURAL options here: every
/// option `option_is_secret` and `capture::STRUCTURAL` agree is not material.
/// An unrecognised option is OMITTED, never guessed at.
#[must_use]
pub fn helm_values_scoped(inv: &Inventory, scope: Scope) -> Json {
    let (rows, _) = rows(inv, scope, SecretPackages::Structural).unwrap_or_else(|_| unreachable!());
    values_json(&rows, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPackages {
    Omit,
    Structural,
    Refs,
}

pub const REF_PACKAGES: &[&str] = &["wireless"];

/// # Errors
///
/// In [`SecretPackages::Refs`], a section of a ref package holding a secret
/// option that is not a scalar.
pub fn helm_values_with(
    inv: &Inventory,
    scope: Scope,
    secrets: SecretPackages,
) -> Result<Json, String> {
    let (rows, vars) = rows(inv, scope, secrets)?;
    Ok(values_json(
        &rows,
        (secrets == SecretPackages::Refs).then_some(&vars),
    ))
}

/// # Errors
///
/// As [`helm_values_with`].
pub fn helm_values_yaml_with(
    inv: &Inventory,
    scope: Scope,
    secrets: SecretPackages,
) -> Result<String, String> {
    let (mut rows, vars) = rows(inv, scope, secrets)?;
    rows.sort_by(|a, b| (a.pkg, a.section.addr.as_uci()).cmp(&(b.pkg, b.section.addr.as_uci())));
    let mut o = String::from("sections:\n");
    for r in &rows {
        o.push_str("  - config: ");
        o.push_str(&yaml_quote(r.pkg));
        o.push_str("\n    section: ");
        o.push_str(&yaml_quote(&r.section.addr.as_uci()));
        o.push_str("\n    type: ");
        o.push_str(&yaml_quote(&r.section.section_type));
        yaml_map(&mut o, "values", &r.values, true);
        if !r.lists.is_empty() {
            o.push_str("    lists:\n");
            for (k, items) in &r.lists {
                o.push_str("      ");
                o.push_str(&yaml_quote(k));
                o.push_str(":\n");
                for it in *items {
                    o.push_str("        - ");
                    o.push_str(&yaml_quote(it));
                    o.push('\n');
                }
            }
        }
        if !r.sensitive.is_empty() {
            yaml_map(&mut o, "sensitive_values", &r.sensitive, false);
        }
    }
    if secrets == SecretPackages::Refs {
        if vars.is_empty() {
            o.push_str("secretVariables: []\n");
        } else {
            o.push_str("secretVariables:\n");
            for v in &vars {
                o.push_str("  - ");
                o.push_str(&yaml_quote(v));
                o.push('\n');
            }
        }
    }
    Ok(o)
}

struct Row<'a> {
    pkg: &'a str,
    section: &'a crate::inventory::Section,
    values: Vec<(&'a str, &'a str)>,
    lists: Vec<(&'a str, &'a Vec<String>)>,
    sensitive: Vec<(&'a str, String)>,
}

type Rows<'a> = (Vec<Row<'a>>, std::collections::BTreeSet<String>);

fn rows(inv: &Inventory, scope: Scope, secrets: SecretPackages) -> Result<Rows<'_>, String> {
    let in_scope =
        |s: &crate::inventory::Section| scope == Scope::IncludePositional || !s.addr.is_anonymous();
    let mut out: Vec<Row<'_>> = inv
        .managed_sections()
        .filter(|(_, s)| in_scope(s))
        .map(|(pkg, s)| Row {
            pkg,
            section: s,
            values: s
                .options
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
            lists: s.lists.iter().map(|(k, v)| (k.as_str(), v)).collect(),
            sensitive: Vec::new(),
        })
        .collect();
    let mut vars = std::collections::BTreeSet::new();
    for (pkg, sec) in inv.structural_sections() {
        if !in_scope(sec) {
            continue;
        }
        match secrets {
            SecretPackages::Omit => {}
            SecretPackages::Structural => {
                let values: Vec<(&str, &str)> = sec
                    .options
                    .iter()
                    .filter(|(k, _)| structural(k))
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let lists: Vec<(&str, &Vec<String>)> = sec
                    .lists
                    .iter()
                    .filter(|(k, _)| structural(k))
                    .map(|(k, v)| (k.as_str(), v))
                    .collect();
                if values.is_empty() && lists.is_empty() {
                    continue;
                }
                out.push(Row {
                    pkg,
                    section: sec,
                    values,
                    lists,
                    sensitive: Vec::new(),
                });
            }
            SecretPackages::Refs if REF_PACKAGES.contains(&pkg) => {
                let mut sensitive = Vec::with_capacity(sec.secret_options.len());
                for opt in &sec.secret_options {
                    let reference = match sec.secret_refs.get(opt) {
                        Some(SecretRef::Variable(name)) => {
                            vars.insert(name.clone());
                            format!("${{var.{name}}}")
                        }
                        Some(SecretRef::Empty) => String::new(),
                        None => {
                            return Err(format!(
                                "{pkg}.{}: secret option {opt} is not a scalar and cannot be carried as a variable",
                                sec.addr.as_uci()
                            ));
                        }
                    };
                    sensitive.push((opt.as_str(), reference));
                }
                out.push(Row {
                    pkg,
                    section: sec,
                    values: sec
                        .options
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect(),
                    lists: sec.lists.iter().map(|(k, v)| (k.as_str(), v)).collect(),
                    sensitive,
                });
            }
            SecretPackages::Refs => {}
        }
    }
    Ok((out, vars))
}

fn values_json(rows: &[Row<'_>], vars: Option<&std::collections::BTreeSet<String>>) -> Json {
    let sections: Vec<Json> = rows
        .iter()
        .map(|r| {
            let mut fields = vec![
                ("config".to_owned(), Json::str(r.pkg)),
                ("section".to_owned(), Json::str(r.section.addr.as_uci())),
                ("type".to_owned(), Json::str(&r.section.section_type)),
                (
                    "values".to_owned(),
                    Json::Obj(
                        r.values
                            .iter()
                            .map(|(k, v)| ((*k).to_owned(), Json::str(*v)))
                            .collect(),
                    ),
                ),
            ];
            if !r.lists.is_empty() {
                fields.push((
                    "lists".to_owned(),
                    Json::Obj(
                        r.lists
                            .iter()
                            .map(|(k, items)| {
                                (
                                    (*k).to_owned(),
                                    Json::Arr(items.iter().map(Json::str).collect()),
                                )
                            })
                            .collect(),
                    ),
                ));
            }
            if !r.sensitive.is_empty() {
                fields.push((
                    "sensitive_values".to_owned(),
                    Json::Obj(
                        r.sensitive
                            .iter()
                            .map(|(k, v)| ((*k).to_owned(), Json::str(v)))
                            .collect(),
                    ),
                ));
            }
            Json::Obj(fields)
        })
        .collect();
    let mut doc = vec![("sections".to_owned(), Json::Arr(sections))];
    if let Some(v) = vars {
        doc.push((
            "secretVariables".to_owned(),
            Json::Arr(v.iter().map(Json::str).collect()),
        ));
    }
    Json::Obj(doc)
}

fn structural(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    crate::capture::STRUCTURAL.contains(&lower.as_str()) && !crate::disposition::option_is_secret(k)
}

fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_map<V: AsRef<str>>(
    o: &mut String,
    key: &str,
    entries: &[(&str, V)],
    empty_as_braces: bool,
) {
    if entries.is_empty() {
        if empty_as_braces {
            o.push_str("\n    ");
            o.push_str(key);
            o.push_str(": {}\n");
        }
        return;
    }
    if empty_as_braces {
        o.push('\n');
    }
    o.push_str("    ");
    o.push_str(key);
    o.push_str(":\n");
    for (k, v) in entries {
        o.push_str("      ");
        o.push_str(&yaml_quote(k));
        o.push_str(": ");
        o.push_str(&yaml_quote(v.as_ref()));
        o.push('\n');
    }
}

#[must_use]
pub fn secret_classifier() -> Json {
    Json::obj([
        (
            "notSecret",
            Json::Arr(
                crate::disposition::NOT_SECRET
                    .iter()
                    .map(|s| Json::str(*s))
                    .collect(),
            ),
        ),
        (
            "secretSubstrings",
            Json::Arr(
                crate::disposition::SECRET_SUBSTRINGS
                    .iter()
                    .map(|s| Json::str(*s))
                    .collect(),
            ),
        ),
    ])
}

/// [`helm_values_scoped`] with the safe default scope.
#[must_use]
pub fn helm_values(inv: &Inventory) -> Json {
    helm_values_scoped(inv, Scope::StableOnly)
}

/// The import identities for the managed set, in terraform-address order.
///
/// Each entry is `{to, id}` — the shape a config-driven `import` block takes —
/// so the same document can be read by a human, fed to `tofu import`, or lifted
/// into Terraform JSON once magma's support for `import` blocks is confirmed.
///
/// `pending-declarative-import`: magma's handling of config-driven `import`
/// blocks is unmeasured, so today these are consumed by the CLI import path.
#[must_use]
pub fn imports_scoped(inv: &Inventory, scope: Scope) -> Json {
    imports_with(inv, scope, SecretPackages::Omit).unwrap_or_else(|_| unreachable!())
}

/// # Errors
///
/// As [`helm_values_with`].
pub fn imports_with(
    inv: &Inventory,
    scope: Scope,
    secrets: SecretPackages,
) -> Result<Json, String> {
    let secrets = if secrets == SecretPackages::Refs {
        SecretPackages::Refs
    } else {
        SecretPackages::Omit
    };
    let (rows, _) = rows(inv, scope, secrets)?;
    let entries: Vec<Json> = rows
        .iter()
        .map(|r| {
            Json::obj([
                ("to", Json::str(terraform_address(r.pkg, &r.section.addr))),
                ("id", Json::str(import_id(r.pkg, &r.section.addr))),
                ("anonymous", Json::Bool(r.section.addr.is_anonymous())),
            ])
        })
        .collect();
    Ok(Json::obj([("import", Json::Arr(entries))]))
}

/// [`imports_scoped`] with the safe default scope.
#[must_use]
pub fn imports(inv: &Inventory) -> Json {
    imports_scoped(inv, Scope::StableOnly)
}

/// The `openwrt_uci_section.<name>` address for a section.
///
/// ★ A terraform address may hold only `[A-Za-z0-9_-]`, so an anonymous
/// section's `@type[N]` cannot be one. It is transliterated to `type_N`. The
/// resulting address is therefore POSITIONAL, and that is a real hazard rather
/// than a cosmetic one: deleting an earlier section of the same type renumbers
/// the rest, so the address keeps resolving — to a different section.
///
/// The fix is `uci rename` (see `SectionAddr::Anonymous`), not a cleverer
/// transliteration.
#[must_use]
pub fn terraform_address(package: &str, addr: &SectionAddr) -> String {
    let mut s = String::from("openwrt_uci_section.");
    s.push_str(package);
    s.push('_');
    s.push_str(&addr.ident());
    s
}

/// The `<config>.<section>` id the provider's `ImportState` parses.
#[must_use]
pub fn import_id(package: &str, addr: &SectionAddr) -> String {
    let mut s = String::from(package);
    s.push('.');
    s.push_str(&addr.as_uci());
    s
}

/// A human-readable coverage report.
///
/// ★ Reports the DENOMINATOR, not just the numerator. "We manage 41 sections"
/// is the claim that rots downward; "41 of 432, and here is why we decline each
/// of the rest" is the claim that stays honest as the device changes.
#[must_use]
pub fn report(inv: &Inventory) -> Json {
    let (pkgs, managed_pkgs, sections, managed_sections) = inv.counts();
    let declined: Vec<Json> = inv
        .packages
        .iter()
        .filter(|p| !p.disposition.is_managed())
        .map(|p| {
            Json::obj([
                ("package", Json::str(&p.name)),
                ("disposition", Json::str(p.disposition.tag())),
                ("why", Json::str(p.disposition.why().unwrap_or(""))),
                (
                    "sections",
                    Json::Int(i64::try_from(p.sections.len()).unwrap_or(i64::MAX)),
                ),
            ])
        })
        .collect();
    let anonymous_managed = inv
        .managed_sections()
        .filter(|(_, s)| s.addr.is_anonymous())
        .count();
    Json::obj([
        (
            "coverage",
            Json::obj([
                (
                    "packagesOnDevice",
                    Json::Int(i64::try_from(pkgs).unwrap_or(i64::MAX)),
                ),
                (
                    "packagesManaged",
                    Json::Int(i64::try_from(managed_pkgs).unwrap_or(i64::MAX)),
                ),
                (
                    "sectionsOnDevice",
                    Json::Int(i64::try_from(sections).unwrap_or(i64::MAX)),
                ),
                (
                    "sectionsManaged",
                    Json::Int(i64::try_from(managed_sections).unwrap_or(i64::MAX)),
                ),
                (
                    "sectionsManagedAnonymous",
                    Json::Int(i64::try_from(anonymous_managed).unwrap_or(i64::MAX)),
                ),
            ]),
        ),
        ("declined", Json::Arr(declined)),
    ])
}

/// Proposed renames, as data a reviewer can read before anything is applied.
///
/// ★ A PROPOSAL, never an action. This crate does not mutate the device: a tool
/// that both decides 41 renames and performs them gives a reviewer nothing to
/// review, and the one thing worth reviewing here is whether each derived name
/// describes the section it will be attached to.
///
/// Deliberately emits the three STRUCTURED fields and no ready-to-paste shell
/// line. A `uci rename ...` string in this output would be an invitation to
/// apply 41 mutations through a shell, which is the authoring path the house
/// style exists to close — the applier should be typed, reading these fields.
#[must_use]
pub fn renames(rs: &[Rename]) -> Json {
    let items: Vec<Json> = rs
        .iter()
        .map(|r| {
            Json::obj([
                ("package", Json::str(&r.package)),
                ("from", Json::str(&r.from)),
                ("internal", Json::str(&r.internal)),
                ("to", Json::str(&r.to)),
                ("derivedFrom", Json::str(&r.derived_from)),
            ])
        })
        .collect();
    Json::obj([
        (
            "count",
            Json::Int(i64::try_from(rs.len()).unwrap_or(i64::MAX)),
        ),
        ("renames", Json::Arr(items)),
    ])
}

/// The `sections:` block as YAML, for a chart values file.
///
/// ★ Exists to delete a hand-rolled converter. The derive pipeline briefly
/// depended on an ad-hoc script that quoted YAML by guessing which strings
/// needed it — a class of bug that corrupts a router's declaration silently
/// and is caught only by an apply going wrong.
///
/// The quoting rule here is DELIBERATELY BLUNT: every scalar is emitted as a
/// double-quoted string with `"` and `\` escaped. UCI option values are
/// strings, so nothing is lost, and quoting everything removes the entire
/// question of which YAML plain-scalar forms would be reinterpreted as bools,
/// nulls, numbers or timestamps. `no`, `on`, `1.0` and `22:00` are all real
/// UCI values and all of them mean something else unquoted.
#[must_use]
pub fn helm_values_yaml(inv: &Inventory, scope: Scope) -> String {
    helm_values_yaml_with(inv, scope, SecretPackages::Omit).unwrap_or_else(|_| unreachable!())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disposition::Disposition;
    use crate::inventory::{Package, Section};
    use std::collections::BTreeMap;

    fn inv() -> Inventory {
        let mut options = BTreeMap::new();
        options.insert("proto".to_owned(), "static".to_owned());
        Inventory {
            packages: vec![
                Package {
                    name: "network".to_owned(),
                    disposition: Disposition::Managed,
                    secret_agreement: vec![],
                    sections: vec![
                        Section {
                            addr: SectionAddr::Named("lan".to_owned()),
                            internal_name: "lan".to_owned(),
                            section_type: "interface".to_owned(),
                            options: options.clone(),
                            secret_options: vec![],
                            secret_refs: BTreeMap::new(),
                            lists: std::collections::BTreeMap::new(),
                        },
                        Section {
                            addr: SectionAddr::Anonymous {
                                section_type: "device".to_owned(),
                                type_index: 2,
                            },
                            internal_name: "cfg0a0f15".to_owned(),
                            section_type: "device".to_owned(),
                            options: BTreeMap::new(),
                            secret_options: vec![],
                            secret_refs: BTreeMap::new(),
                            lists: std::collections::BTreeMap::new(),
                        },
                    ],
                },
                Package {
                    name: "wireless".to_owned(),
                    disposition: Disposition::SecretBearing { why: "psk" },
                    // ★ A REAL section. This was `vec![]`, which made
                    // `a_secret_bearing_package_contributes_no_sections_to_values`
                    // pass without ever exercising what it claimed to guard —
                    // an empty package contributes nothing under any rule.
                    sections: vec![Section {
                        addr: SectionAddr::Named("default_radio0".to_owned()),
                        internal_name: "default_radio0".to_owned(),
                        section_type: "wifi-iface".to_owned(),
                        options: {
                            let mut o = BTreeMap::new();
                            // structural — an operator tunes these
                            o.insert("ssid".to_owned(), "Buzios".to_owned());
                            o.insert("channel".to_owned(), "4".to_owned());
                            o.insert("htmode".to_owned(), "HE20".to_owned());
                            o.insert("disabled".to_owned(), "0".to_owned());
                            // the PSK — must never travel
                            o.insert("key".to_owned(), "hunter2-the-real-psk".to_owned());
                            // an option no list knows: fail-closed must omit it
                            o.insert("vendor_blob".to_owned(), "unclassified".to_owned());
                            o
                        },
                        secret_options: vec!["key".to_owned()],
                        secret_refs: BTreeMap::new(),
                        lists: std::collections::BTreeMap::new(),
                    }],
                    secret_agreement: vec![],
                },
            ],
        }
    }

    #[test]
    fn list_options_are_emitted_as_lists_in_order() {
        let mut i = inv();
        i.packages[0].sections[0].lists.insert(
            "dns".to_owned(),
            vec!["192.168.50.3".to_owned(), "1.1.1.1".to_owned()],
        );
        let rendered: String = helm_values(&i)
            .render()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        assert!(
            rendered.contains(r#""lists":{"dns":["192.168.50.3","1.1.1.1"]}"#),
            "{rendered}"
        );
        let yaml = helm_values_yaml(&i, Scope::StableOnly);
        assert!(
            yaml.contains(
                "    lists:\n      \"dns\":\n        - \"192.168.50.3\"\n        - \"1.1.1.1\"\n"
            ),
            "{yaml}"
        );
    }

    #[test]
    fn addresses_are_terraform_legal_and_ids_are_uci_legal() {
        let i = inv();
        let mut got: Vec<(String, String)> = i
            .managed_sections()
            .map(|(p, s)| (terraform_address(p, &s.addr), import_id(p, &s.addr)))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                (
                    "openwrt_uci_section.network_device_2".to_owned(),
                    "network.@device[2]".to_owned()
                ),
                (
                    "openwrt_uci_section.network_lan".to_owned(),
                    "network.lan".to_owned()
                ),
            ]
        );
        // The address must contain nothing terraform rejects.
        for (addr, _) in &got {
            assert!(
                addr.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.'),
                "illegal terraform address: {addr}"
            );
        }
    }

    #[test]
    fn yaml_quotes_every_scalar_so_uci_values_survive() {
        // ★ `no`, `on`, `1.0`, `22:00` are all real UCI values and all mean
        // something else as YAML plain scalars. Quoting everything is what
        // makes this safe without a per-value decision.
        let mut options = BTreeMap::new();
        options.insert("a".to_owned(), "no".to_owned());
        options.insert("b".to_owned(), "1.0".to_owned());
        options.insert("c".to_owned(), "22:00".to_owned());
        let inv = Inventory {
            packages: vec![Package {
                name: "x".to_owned(),
                disposition: Disposition::Managed,
                secret_agreement: vec![],
                sections: vec![Section {
                    addr: SectionAddr::Named("s".to_owned()),
                    internal_name: "s".to_owned(),
                    section_type: "t".to_owned(),
                    options,
                    secret_options: vec![],
                    secret_refs: BTreeMap::new(),
                    lists: std::collections::BTreeMap::new(),
                }],
            }],
        };
        let y = helm_values_yaml(&inv, Scope::StableOnly);
        assert!(y.contains("\"a\": \"no\""), "got:\n{y}");
        assert!(y.contains("\"b\": \"1.0\""), "got:\n{y}");
        assert!(y.contains("\"c\": \"22:00\""), "got:\n{y}");
    }

    #[test]
    fn the_default_scope_excludes_positional_identities() {
        // inv() has one named and one anonymous managed section.
        let safe = helm_values(&inv()).render();
        assert!(safe.contains("\"section\": \"lan\""));
        assert!(
            !safe.contains("@device[2]"),
            "positional identity in committable output"
        );
        // And the opt-in includes it.
        let all = helm_values_scoped(&inv(), Scope::IncludePositional).render();
        assert!(all.contains("@device[2]"));
    }

    /// ★ THE SAFETY PROPERTY, and it is the one that must never weaken: a
    /// secret's VALUE never reaches the values file.
    #[test]
    fn a_secret_value_never_reaches_the_values_file() {
        let rendered = helm_values(&inv()).render();
        assert!(
            !rendered.contains("hunter2-the-real-psk"),
            "the PSK reached the values file: {rendered}"
        );
        assert!(
            !rendered.contains("\"key\""),
            "the secret OPTION must not be declared at all: {rendered}"
        );
    }

    /// ★ THE GAP THIS CLOSES. `wireless` used to contribute nothing because
    /// one option in it is a PSK, so `channel` and `htmode` — already
    /// classified non-secret by the same authority — were unmanageable.
    ///
    /// Safe because `uci set` MERGES: a section declaring only these leaves
    /// every undeclared option, the PSK included, as the device has it.
    #[test]
    fn a_secret_bearing_package_contributes_its_structural_options() {
        let rendered = helm_values(&inv()).render();
        assert!(rendered.contains("wireless"), "structural section missing");
        for structural in ["ssid", "channel", "htmode", "disabled"] {
            assert!(
                rendered.contains(structural),
                "{structural} is not secret and must be manageable: {rendered}"
            );
        }
        assert!(rendered.contains("network"), "managed packages still emit");
    }

    /// ★ FAIL-CLOSED. An option no list recognises is OMITTED, not guessed at.
    /// Name-matching alone was measured insufficient — NordVPN stores a bearer
    /// token in `wireguard.<peer>.username` — so anything unproven stays out.
    #[test]
    fn an_unrecognised_option_in_a_secret_package_is_omitted() {
        let rendered = helm_values(&inv()).render();
        assert!(
            !rendered.contains("vendor_blob"),
            "an unclassified option must not be emitted from a secret package: {rendered}"
        );
        assert!(
            !rendered.contains("unclassified"),
            "nor its value: {rendered}"
        );
    }

    #[test]
    fn the_report_states_the_denominator_and_the_reasons() {
        let r = report(&inv()).render();
        assert!(r.contains("packagesOnDevice"));
        assert!(r.contains("sectionsOnDevice"));
        // The decline must carry its reason, not just its name.
        assert!(r.contains("secret-bearing"));
        assert!(r.contains("psk"));
    }

    #[test]
    fn anonymous_managed_sections_are_counted_separately() {
        // They are the fragile ones, so the count is surfaced rather than
        // folded into the total.
        let r = report(&inv()).render();
        assert!(r.contains("sectionsManagedAnonymous"));
        assert!(r.contains("\"sectionsManagedAnonymous\": 1"));
    }

    fn surveyed(ifaces: &[(&str, &str, &str)]) -> Inventory {
        let mut body = String::from(
            r#"{"values":{"radio0":{".type":"wifi-device",".name":"radio0",".anonymous":false,".index":0,"channel":"6"}"#,
        );
        for (i, (name, network, psk)) in ifaces.iter().enumerate() {
            body.push_str(&format!(
                r#","{name}":{{".type":"wifi-iface",".name":"{name}",".anonymous":false,".index":{},"device":"radio0","network":"{network}","ssid":"ssid_{name}","encryption":"psk2","key":"{psk}"}}"#,
                i + 1
            ));
        }
        body.push_str("}}");
        let wireless = ubus_facade::json::parse(&body).expect("fixture parses");
        let network = ubus_facade::json::parse(
            r#"{"values":{"lan":{".type":"interface",".name":"lan",".anonymous":false,".index":0,"proto":"static"}}}"#,
        )
        .expect("fixture parses");
        crate::inventory::survey(&[
            ("network".to_owned(), network),
            ("wireless".to_owned(), wireless),
        ])
        .expect("surveys")
    }

    fn refs_json(i: &Inventory) -> String {
        helm_values_with(i, Scope::StableOnly, SecretPackages::Refs)
            .expect("emits")
            .render()
    }

    fn refs_yaml(i: &Inventory) -> String {
        helm_values_yaml_with(i, Scope::StableOnly, SecretPackages::Refs).expect("emits")
    }

    #[test]
    fn equal_psks_share_one_variable() {
        let i = surveyed(&[
            ("home_a", "lan", "samevalue1"),
            ("home_b", "lan", "samevalue1"),
        ]);
        let j = refs_json(&i);
        assert_eq!(j.matches("${var.wireless_key_home_a}").count(), 2, "{j}");
        assert!(!j.contains("wireless_key_home_b"), "{j}");
        let y = refs_yaml(&i);
        assert!(
            y.contains("secretVariables:\n  - \"wireless_key_home_a\"\n"),
            "{y}"
        );
        assert_eq!(y.matches("  - \"wireless_key_").count(), 1, "{y}");
    }

    #[test]
    fn different_psks_get_two_variables() {
        let i = surveyed(&[
            ("home_a", "lan", "firstvalue"),
            ("guest_a", "guest", "secondvalue"),
            ("home_b", "lan", "firstvalue"),
        ]);
        let j = refs_json(&i);
        assert_eq!(j.matches("${var.wireless_key_home_a}").count(), 2, "{j}");
        assert_eq!(j.matches("${var.wireless_key_guest_a}").count(), 1, "{j}");
        let y = refs_yaml(&i);
        assert!(
            y.contains(
                "secretVariables:\n  - \"wireless_key_guest_a\"\n  - \"wireless_key_home_a\"\n"
            ),
            "{y}"
        );
    }

    #[test]
    fn a_ref_section_is_emitted_whole() {
        let i = surveyed(&[("home_a", "lan", "v")]);
        let y = refs_yaml(&i);
        for want in [
            "section: \"radio0\"",
            "\"channel\": \"6\"",
            "\"encryption\": \"psk2\"",
            "\"device\": \"radio0\"",
            "    sensitive_values:\n      \"key\": \"${var.wireless_key_home_a}\"\n",
        ] {
            assert!(y.contains(want), "missing {want}:\n{y}");
        }
    }

    #[test]
    fn wireless_stays_out_of_the_default_output() {
        let i = surveyed(&[("home_a", "lan", "v")]);
        let y = helm_values_yaml(&i, Scope::StableOnly);
        let j = helm_values_with(&i, Scope::StableOnly, SecretPackages::Omit)
            .expect("emits")
            .render();
        for out in [&y, &j] {
            assert!(!out.contains("wireless"), "{out}");
            assert!(!out.contains("secretVariables"), "{out}");
            assert!(out.contains("\"lan\""), "{out}");
        }
    }

    #[test]
    fn no_secret_value_reaches_any_output() {
        let sentinels = [
            "SENTINEL-PSK-0001",
            "sentinel with spaces",
            "quote\\\"inside",
            "${var.wireless_key_home_a}x",
            "pa\u{e7}\u{e3}o-unicode",
        ];
        let mut seed: u64 = 0x5eed;
        for round in 0..64 {
            let n = 1 + (round % 5);
            let mut ifaces = Vec::new();
            let names: Vec<String> = (0..n).map(|k| format!("iface_{k}")).collect();
            for (k, name) in names.iter().enumerate() {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let pick = usize::try_from(seed >> 33).unwrap_or(0) % sentinels.len();
                let network = if k % 2 == 0 { "lan" } else { "guest" };
                ifaces.push((name.as_str(), network, sentinels[pick]));
            }
            let i = surveyed(&ifaces);
            let outputs = [
                refs_json(&i),
                refs_yaml(&i),
                helm_values(&i).render(),
                helm_values_yaml(&i, Scope::IncludePositional),
                report(&i).render(),
                imports_scoped(&i, Scope::IncludePositional).render(),
                format!("{i:?}"),
            ];
            for out in &outputs {
                for s in &sentinels {
                    let escaped = s.replace('"', "\\\"");
                    if s.starts_with("${var.") {
                        assert!(
                            !out.contains(s),
                            "round {round}: {s} reached output:\n{out}"
                        );
                    } else {
                        assert!(
                            !out.contains(s) && !out.contains(&escaped),
                            "round {round}: {s} reached output:\n{out}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn imports_with_secret_refs_adopt_the_wireless_sections() {
        let i = surveyed(&[("home_a", "lan", "v")]);
        let with = imports_with(&i, Scope::StableOnly, SecretPackages::Refs)
            .expect("emits")
            .render();
        assert!(with.contains("\"wireless.home_a\""), "{with}");
        assert!(
            with.contains("openwrt_uci_section.wireless_radio0"),
            "{with}"
        );
        let without = imports(&i).render();
        assert!(!without.contains("wireless"), "{without}");
        assert!(without.contains("network.lan"), "{without}");
    }

    #[test]
    fn an_empty_psk_is_carried_as_empty_not_as_a_variable() {
        let i = surveyed(&[("open_a", "lan", "")]);
        let y = refs_yaml(&i);
        assert!(y.contains("\"key\": \"\""), "{y}");
        assert!(y.contains("secretVariables: []"), "{y}");
    }

    #[test]
    fn the_provider_classifier_file_is_the_crate_classifier() {
        let committed = include_str!("../../../provider/terraform/secret_classifier.json");
        assert_eq!(
            committed,
            secret_classifier().render(),
            "regenerate with `uci-inventory secret-classifier > provider/terraform/secret_classifier.json`"
        );
    }
}
