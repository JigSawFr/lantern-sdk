//! What a device is missing (SPEC.md § 6.3).

use std::collections::{HashMap, HashSet};

use crate::generated::models::{App, InstalledApp};
use crate::profiles::{SwitchKind, profile, switch_ids};

/// What a device of `platform` is missing, among `apps` (those of other
/// platforms are left out): for each installed game its newest update above
/// the highest version installed (with `update` in `want`), the add-ons it
/// lacks (`dlc`), the games it lacks (`base`). An installed app that is one of
/// `apps` also installs what it includes (L-6.3-4). An app id listed twice
/// counts by its highest version code, and one the library does not know is
/// ignored.
///
/// `formats` and `satisfies`, when not `None`, are applied last and leave out
/// the apps the device cannot install (L-6.3-3): `None` is no filter, an empty
/// list leaves out every app (every app has a format). The result keeps the
/// order of `apps`.
#[must_use]
pub fn missing(
    apps: &[App],
    platform: &str,
    installed: &[InstalledApp],
    want: &[String],
    formats: Option<&[String]>,
    satisfies: Option<&[String]>,
) -> Vec<App> {
    let mine: Vec<&App> = apps.iter().filter(|a| a.platform == platform).collect();
    let mut have: Vec<(String, i64)> = installed
        .iter()
        .map(|i| (i.app_id.clone(), i.version_code))
        .collect();
    for i in installed {
        for a in &mine {
            if a.app_id == i.app_id && a.version_code == i.version_code {
                for inc in a.includes.iter().flatten() {
                    have.push((inc.app_id.clone(), inc.version_code));
                }
            }
        }
    }
    let replaces = profile(platform).is_some_and(|p| p.newer_base_replaces);
    let mut by_app: HashMap<&str, &App> = HashMap::new();
    for a in &mine {
        by_app.entry(a.app_id.as_str()).or_insert(a);
    }
    // A game's (title id) highest installed base or update.
    let mut highest: HashMap<String, i64> = HashMap::new();
    let mut ids: HashSet<&str> = HashSet::new();
    for (app_id, code) in &have {
        ids.insert(app_id.as_str());
        let (title, kind) = if let Some(known) = by_app.get(app_id.as_str()) {
            (known.title_id.clone(), known.r#type.clone())
        } else if platform == "switch"
            && let Ok((title, kind)) = switch_ids(app_id)
        {
            let kind = match kind {
                SwitchKind::Base => "base",
                SwitchKind::Update => "update",
                SwitchKind::Dlc => "dlc",
            };
            (title, kind.to_owned())
        } else {
            continue; // a game this server does not know
        };
        if kind == "base" || kind == "update" {
            let entry = highest.entry(title).or_insert(*code);
            *entry = (*entry).max(*code);
        }
    }
    let wants = |word: &str| want.iter().any(|w| w == word);
    let mut chosen: HashSet<&str> = HashSet::new(); // by app id (of the listing)
    for (title, code) in &highest {
        let mut updates: Vec<&App> = Vec::new();
        let mut newest = -1;
        for a in &mine {
            if a.title_id != *title {
                continue;
            }
            let is_update = if replaces {
                a.r#type == "base" && ids.contains(a.app_id.as_str())
            } else {
                a.r#type == "update"
            };
            if is_update {
                updates.push(a);
                newest = newest.max(a.version_code);
            }
        }
        if wants("update") && newest > *code {
            for a in updates.iter().filter(|a| a.version_code == newest) {
                chosen.insert(a.id.as_str());
            }
        }
        if wants("dlc") {
            for a in &mine {
                if a.title_id == *title && a.r#type == "dlc" && !ids.contains(a.app_id.as_str()) {
                    chosen.insert(a.id.as_str());
                }
            }
        }
    }
    if wants("base") {
        for a in &mine {
            if a.r#type == "base" && !highest.contains_key(&a.title_id) {
                chosen.insert(a.id.as_str());
            }
        }
    }
    mine.into_iter()
        .filter(|a| chosen.contains(a.id.as_str()) && installable(a, formats, satisfies))
        .cloned()
        .collect()
}

fn installable(app: &App, formats: Option<&[String]>, satisfies: Option<&[String]>) -> bool {
    if formats.is_some_and(|list| !list.contains(&app.format)) {
        return false;
    }
    satisfies.is_none_or(|list| {
        app.requires
            .iter()
            .flatten()
            .all(|token| list.contains(token))
    })
}
