//! The routes of the families that read the library besides `library` itself:
//! `titles` (SPEC.md § 7), `changes` (§ 6.4), `sections` (§ 6.5), `homebrew`
//! (§ 8) and `cheats` (§ 10), with the images a title shows (§ 7.1).
//!
//! Each of them leaves out what the caller's rating cap hides (SPEC.md § 5.6,
//! [`super::caps`]): a title above it, its apps and cheat sets, a homebrew above it.

use std::collections::HashMap;

use serde_json::Value;

use super::auth::Caller;
use super::library::CheatDraft;
use super::paging::{Key, SortKey, page_size, scope};
use super::respond::{json_reply, platform_of, query, set_caching};
use super::{BODY_LIMIT, Body, Journal, Problem, Reply, Request, Server, arg, document_within};
use crate::documents::SCHEMA;
use crate::generated::models::{
    Changes, CheatSet, CheatSets, CheatWrite, Homebrew, HomebrewPage, HomebrewUpdatesRequest,
    Package, Section, Sections, Title, TitleChanges, Titles,
};
use crate::homebrew::caseless_key;
use crate::limits::{CHEAT_SET, NOTE, TITLES_AT_ONCE, printable};
use crate::profiles::{profile, title_id_ok};
use crate::transport::Headers;
use crate::vocabulary::{BUILD_ID, CORE_ID, KINDS, PLATFORM, WORD, is_homebrew_id};

/// How `GET` and `HEAD` are the only methods of a route that reads.
const READ: &[&str] = &["GET", "HEAD"];

/// A cheat set's source (SPEC.md § 10): 1 to 64 letters, digits, spaces and `. ' ( ) -`,
/// a letter or a digit first, no space last.
fn source_ok(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let Some((first, rest)) = chars.split_first() else {
        return false;
    };
    chars.len() <= 64
        && first.is_alphanumeric()
        && rest
            .iter()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '\'' | '(' | ')' | '-'))
        && chars.last() != Some(&' ')
}

/// A line of a cheat set in Atmosphère's or `Luma3DS`'s format: a `[name]`, a
/// `{master}`, or words of 8 hex digits (Annex A).
fn cheat_line_ok(line: &str) -> bool {
    static LINE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        crate::vocabulary::pattern(
            r"^\s*(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)?\s*$",
        )
    });
    LINE.is_match(line)
}

/// A route's family, the methods it takes and what answers.
pub(super) type Route = (&'static str, &'static [&'static str], super::Handler);

fn not_offered() -> Problem {
    Problem::not_found("This server does not offer it.")
}

/// The scope a family is read or written with.
pub(super) fn scope_of(family: &str) -> &str {
    match family {
        "cheats.write" => "cheats.write",
        "saves" | "encrypted_saves" => "saves",
        "requests" => "requests",
        "sync" => "sync.read",
        "sync.write" => "sync.write",
        "admin" | "admin.requests" => "admin",
        _ => "library",
    }
}

fn no_content(request: &Request) -> Reply {
    let mut headers = Headers::new();
    set_caching(&mut headers, request);
    Reply {
        status: 204,
        headers,
        body: Body::Empty,
    }
}

impl Server {
    /// Whether the server has the family: the library's, or what the server
    /// itself decides (`changes` needs a journal, writing cheat sets needs
    /// accounts to hold the scope).
    pub(super) fn offers(&self, family: &str) -> bool {
        match family {
            "library" => true,
            "changes" => self.lib.journal().is_some(),
            "cheats.write" => {
                self.gate.is_some() && self.lib.offers("cheats") && self.lib.writes_cheats()
            }
            "saves" => self.gate.is_some() && self.saves.is_some(),
            "encrypted_saves" => {
                self.saves.as_ref().is_some_and(|s| s.encrypted) && self.gate.is_some()
            }
            "requests" => self.gate.is_some() && self.requests.is_some(),
            "admin" => self
                .gate
                .as_ref()
                .is_some_and(|gate| gate.auth.admin.is_some()),
            "admin.requests" => self.offers("admin") && self.requests.is_some(),
            "events" => self.events.is_some(),
            "peers" => self.peers.is_some(),
            "sync" | "sync.write" => self.gate.is_some() && self.sync.is_some(),
            other => self.lib.offers(other),
        }
    }

    /// The routes of a path that these families take, empty for any other.
    #[allow(clippy::too_many_lines)]
    pub(super) fn family_routes(segments: &[&str]) -> Vec<Route> {
        let route =
            |family, methods, handler: super::Handler| -> Route { (family, methods, handler) };
        match segments {
            ["changes"] => vec![
                route("changes", READ, |s, r, c, _| s.handle_changes(r, c)),
                route("events", READ, |s, r, c, _| s.handle_long_poll(r, c)),
            ],
            ["events"] => vec![route("events", &["GET"], |s, r, c, _| {
                s.handle_events(r, c)
            })],
            ["media", name] if !name.is_empty() => {
                vec![route("titles", READ, |s, r, _, a| {
                    s.handle_media(r, arg(a, 1))
                })]
            }
            ["titles"] => vec![route("titles", READ, |s, r, c, _| s.handle_titles(r, c))],
            ["titles", "changes"] => {
                vec![route("titles", READ, |s, r, c, _| {
                    s.handle_title_changes(r, c)
                })]
            }
            ["titles", id] if !id.is_empty() => {
                vec![route("titles", READ, |s, r, c, a| {
                    s.handle_title(r, c, arg(a, 1))
                })]
            }
            ["homebrew"] => vec![route("homebrew", READ, |s, r, c, _| {
                s.handle_homebrew_list(r, c)
            })],
            ["homebrew", "updates"] => vec![route("homebrew", &["POST"], |s, r, c, _| {
                s.handle_homebrew_updates(r, c)
            })],
            ["homebrew", id] if !id.is_empty() => {
                vec![route("homebrew", READ, |s, r, c, a| {
                    s.handle_homebrew(r, c, arg(a, 1))
                })]
            }
            ["sections"] => vec![route("sections", READ, |s, r, c, _| {
                s.handle_sections(r, c)
            })],
            ["cheats"] => vec![
                route("cheats", READ, |s, r, c, _| s.handle_cheats(r, c)),
                route("cheats.write", &["POST"], |s, r, _, _| {
                    s.handle_cheat_post(r)
                }),
            ],
            ["cheats", id] if !id.is_empty() => vec![
                route("cheats", READ, |s, r, c, a| {
                    s.handle_cheat_text(r, c, arg(a, 1))
                }),
                route("cheats.write", &["PUT", "DELETE"], |s, r, _, a| {
                    s.handle_cheat_write(r, arg(a, 1))
                }),
            ],
            ["saves"] => vec![route("saves", READ, |s, r, c, _| s.handle_saves(r, c))],
            ["saves", title] if !title.is_empty() => {
                vec![route("saves", &["POST"], |s, r, c, a| {
                    s.handle_save_post(r, c, arg(a, 1))
                })]
            }
            ["saves", title, "uploads"] if !title.is_empty() => {
                vec![route("saves", &["POST"], |s, r, c, a| {
                    s.handle_upload_open(r, c, arg(a, 1))
                })]
            }
            ["saves", title, save] if !title.is_empty() && !save.is_empty() => {
                vec![route("saves", &["GET", "HEAD", "DELETE"], |s, r, c, a| {
                    s.handle_save_one(r, c, arg(a, 1), arg(a, 2))
                })]
            }
            ["uploads", id] if !id.is_empty() => vec![route(
                "saves",
                &["HEAD", "PATCH", "DELETE"],
                |s, r, c, a| s.handle_upload(r, c, arg(a, 1)),
            )],
            ["requests"] => vec![route("requests", &["GET", "HEAD", "POST"], |s, r, c, _| {
                s.handle_requests(r, c)
            })],
            ["requests", id] if !id.is_empty() => {
                vec![route("requests", &["DELETE"], |s, r, c, a| {
                    s.handle_request_delete(r, c, arg(a, 1))
                })]
            }
            ["grants", "sha256", sha256] if !sha256.is_empty() => {
                vec![route("peers", READ, |s, r, c, a| {
                    s.handle_grant(r, c, arg(a, 2))
                })]
            }
            ["chunks", "sha256", sha256] if !sha256.is_empty() => {
                vec![route("deltas", READ, |s, r, c, a| {
                    s.handle_chunks(r, c, arg(a, 2))
                })]
            }
            ["sync"] => vec![
                route("sync", READ, |s, r, c, _| s.handle_sync_overview(r, c)),
                route("sync.write", &["DELETE"], |s, r, c, _| {
                    s.handle_sync_erase(r, c)
                }),
            ],
            ["sync", name] if !name.is_empty() => vec![
                route("sync", READ, |s, r, c, a| {
                    s.handle_sync_read(r, c, arg(a, 1))
                }),
                route("sync.write", &["PATCH", "DELETE"], |s, r, c, a| {
                    s.handle_sync_write(r, c, arg(a, 1))
                }),
            ],
            ["admin", rest @ ..] => Self::admin_routes(rest),
            _ => Vec::new(),
        }
    }

    fn languages(request: &Request) -> Vec<String> {
        crate::http::accept_languages(request.headers.get("Accept-Language"))
    }

    fn journal(&self) -> Result<&dyn Journal, Problem> {
        self.lib.journal().ok_or_else(not_offered)
    }

    // Changes (SPEC.md § 6.4, § 7.3).

    /// `GET <base>/v1/changes` (SPEC.md § 6.4).
    fn handle_changes(&self, request: &Request, caller: &Caller) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let journal = self.journal()?;
        let current = journal.position();
        let token = self.since.give("s", &journal.epoch(), current);
        let mut document = Changes {
            schema: SCHEMA,
            since: token,
            ..Changes::default()
        };
        if let Some(since) = q.get("since") {
            let after =
                self.since
                    .position("s", since, &journal.epoch(), journal.oldest(), current)?;
            let (added, removed) = journal
                .app_changes(after, platform.as_deref())
                .map_err(|e| self.fail(request, e))?;
            let hider = self.hider(request, caller)?;
            document.added = added
                .into_iter()
                .filter(|a| a.platform != "web" && !hider.hides(&a.platform, &a.title_id))
                .map(|a| self.complete(a))
                .collect();
            document.removed = removed;
        }
        json_reply(request, 200, &document)
    }

    /// `GET <base>/v1/titles/changes` (SPEC.md § 7.3): § 6.4's rules for titles.
    fn handle_title_changes(&self, request: &Request, caller: &Caller) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let journal = self.journal()?;
        let current = journal.position();
        let mut document = TitleChanges {
            schema: SCHEMA,
            since: self.since.give("t", &journal.epoch(), current),
            ..TitleChanges::default()
        };
        if let Some(since) = q.get("since") {
            let after =
                self.since
                    .position("t", since, &journal.epoch(), journal.oldest(), current)?;
            let (titles, removed) = journal
                .title_changes(after, platform.as_deref(), &Self::languages(request))
                .map_err(|e| self.fail(request, e))?;
            let hider = self.hider(request, caller)?;
            document.titles = titles
                .into_iter()
                .filter(|t| !hider.hides_rated(t.ratings.as_deref()))
                .collect();
            document.removed = removed;
        }
        json_reply(request, 200, &document)
    }

    // Titles (SPEC.md § 7).

    /// The titles of the platform the client named, or of every one.
    fn titles_of(
        &self,
        request: &Request,
        caller: &Caller,
        platform: Option<&str>,
    ) -> Result<Vec<Title>, Problem> {
        let hider = self.hider(request, caller)?;
        Ok(self
            .lib
            .titles(&Self::languages(request))
            .map_err(|e| self.fail(request, e))?
            .into_iter()
            .filter(|t| platform.is_none_or(|p| t.platform == p))
            .filter(|t| !hider.hides_rated(t.ratings.as_deref()))
            .collect())
    }

    /// `GET <base>/v1/titles?ids=` (SPEC.md § 7.2).
    fn handle_titles(&self, request: &Request, caller: &Caller) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let ids: Vec<&str> = q
            .get("ids")
            .map_or("", String::as_str)
            .split(',')
            .filter(|i| !i.is_empty())
            .collect();
        if ids.is_empty() {
            return Err(Problem::bad_request(
                "ids lists the title ids, comma-separated.",
            ));
        }
        if ids.len() > TITLES_AT_ONCE {
            return Err(Problem::bad_request(&format!(
                "At most {TITLES_AT_ONCE} ids at once."
            )));
        }
        if !ids.iter().all(|i| CORE_ID.is_match(i)) {
            return Err(Problem::bad_request(
                "A title id is 1 to 128 letters, digits, '.', '_' and '-'.",
            ));
        }
        let mut titles: Vec<Title> = self
            .titles_of(request, caller, platform.as_deref())?
            .into_iter()
            .filter(|t| ids.contains(&t.title_id.as_str()))
            .collect();
        titles.sort_by(|a, b| (&a.platform, &a.title_id).cmp(&(&b.platform, &b.title_id)));
        let mut unknown: Vec<String> = Vec::new();
        for id in ids {
            if titles.iter().all(|t| t.title_id != id) && !unknown.iter().any(|u| u == id) {
                unknown.push(id.to_owned());
            }
        }
        json_reply(
            request,
            200,
            &Titles {
                schema: SCHEMA,
                titles,
                unknown,
                ..Titles::default()
            },
        )
    }

    /// `GET <base>/v1/titles/{title_id}` (SPEC.md § 7.1).
    fn handle_title(&self, request: &Request, caller: &Caller, id: &str) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let mut found: Vec<Title> = self
            .titles_of(request, caller, platform.as_deref())?
            .into_iter()
            .filter(|t| t.title_id == id)
            .collect();
        let mut title = one(&mut found, "title")?;
        title.schema = Some(SCHEMA);
        json_reply(request, 200, &title)
    }

    /// `GET <base>/v1/media/{name}` (SPEC.md § 7.1, L-7.1-2): an image a title
    /// shows, content-addressed, with a long cache lifetime.
    fn handle_media(&self, request: &Request, name: &str) -> Result<Reply, Problem> {
        query(request)?;
        let suffix = format!("/v1/media/{name}");
        let shown = self
            .lib
            .titles(&[])
            .map_err(|e| self.fail(request, e))?
            .iter()
            .flat_map(|t| {
                t.icon
                    .iter()
                    .chain(t.banner.iter())
                    .chain(t.screenshots.iter().flatten())
            })
            .any(|image| image.url.ends_with(&suffix));
        if !shown {
            return Err(Problem::not_found("No such image."));
        }
        let file = self.lib.media(name).map_err(|e| self.fail(request, e))?;
        let mut reply = self.serve_file(request, &file)?;
        if matches!(reply.status, 200 | 206 | 304) {
            let kind = if request.headers.contains("Authorization") {
                "private"
            } else {
                "public"
            };
            reply.headers.set(
                "Cache-Control",
                format!("{kind}, max-age=31536000, immutable"),
            );
        }
        Ok(reply)
    }

    // Sections (SPEC.md § 6.5).

    /// `GET <base>/v1/sections`.
    fn handle_sections(&self, request: &Request, caller: &Caller) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let apps = self.visible_apps(request, caller)?;
        let sections = self
            .lib
            .sections(&Self::languages(request))
            .map_err(|e| self.fail(request, e))?;
        let mut shelves: Vec<Section> = Vec::new();
        for section in sections {
            let mut ids: Vec<String> = Vec::new();
            for id in &section.apps {
                if !ids.contains(id)
                    && apps
                        .iter()
                        .any(|a| a.id == *id && platform.as_deref().is_none_or(|p| a.platform == p))
                {
                    ids.push(id.clone());
                }
            }
            // A shelf of nothing this caller sees is left out.
            if !ids.is_empty() {
                shelves.push(Section {
                    apps: ids,
                    ..section
                });
            }
        }
        json_reply(
            request,
            200,
            &Sections {
                schema: SCHEMA,
                sections: shelves,
                ..Sections::default()
            },
        )
    }

    // Homebrew (SPEC.md § 8).

    /// The homebrew the caller's rating cap does not hide.
    fn homebrew_of(&self, request: &Request, caller: &Caller) -> Result<Vec<Homebrew>, Problem> {
        let hider = self.hider(request, caller)?;
        let mut entries = self
            .lib
            .homebrew(&Self::languages(request))
            .map_err(|e| self.fail(request, e))?;
        entries.retain(|e| !hider.hides_homebrew(e));
        Ok(entries)
    }

    /// An entry as a listing shows it: without its manifests (SPEC.md § 8.2).
    fn listed(mut entry: Homebrew) -> Homebrew {
        let bare = |p: &mut Package| p.manifest = None;
        bare(&mut entry.package);
        entry.packages.iter_mut().flatten().for_each(bare);
        entry.schema = None;
        entry
    }

    fn homebrew_key(entry: &Homebrew) -> SortKey {
        vec![
            Key::Text(caseless_key(&entry.name)),
            Key::Text(entry.platform.clone()),
            Key::Text(entry.id.clone()),
        ]
    }

    /// An entry's kind as a reader reads it: one it does not know, or none, is `app` (L-8.1-1).
    fn kind_of(entry: &Homebrew) -> &str {
        entry
            .kind
            .as_deref()
            .filter(|k| KINDS.contains(k))
            .unwrap_or("app")
    }

    fn homebrew_page(
        &self,
        request: &Request,
        q: &HashMap<String, String>,
        entries: &[Homebrew],
        scope_id: &str,
    ) -> Result<Reply, Problem> {
        let size = page_size(
            q.get("page_size").map(String::as_str),
            self.size,
            self.limit,
        )?;
        let page = self.cursors.paginate(
            entries,
            Self::homebrew_key,
            size,
            q.get("cursor").map(String::as_str),
            scope_id,
        )?;
        json_reply(
            request,
            200,
            &HomebrewPage {
                schema: SCHEMA,
                total: Some(i64::try_from(page.total).unwrap_or(i64::MAX)),
                items: page.items.into_iter().map(Self::listed).collect(),
                next: page.next,
                ..HomebrewPage::default()
            },
        )
    }

    /// `GET <base>/v1/homebrew` (SPEC.md § 8.5).
    fn handle_homebrew_list(&self, request: &Request, caller: &Caller) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let get = |name: &str| q.get(name).map(String::as_str);
        let (text, kind, genre) = (get("q"), get("kind"), get("genre"));
        if kind.is_some_and(|k| !WORD.is_match(k)) {
            return Err(Problem::bad_request(
                "kind is a lower-case word, such as app, game, port or tool.",
            ));
        }
        if genre.is_some_and(|g| !WORD.is_match(g)) {
            return Err(Problem::bad_request(
                "genre is a lower-case word, such as adventure or puzzle.",
            ));
        }
        if get("sort").unwrap_or("name") != "name" {
            return Err(Problem::bad_request("homebrew is sorted by name."));
        }
        if text.is_some_and(|t| t.len() > 256) {
            return Err(Problem::bad_request("q is 256 bytes at most."));
        }
        let needle = text.map(caseless_key);
        let entries: Vec<Homebrew> = self
            .homebrew_of(request, caller)?
            .into_iter()
            .filter(|e| {
                platform.as_deref().is_none_or(|p| e.platform == p)
                    && kind.is_none_or(|k| Self::kind_of(e) == k)
                    && genre.is_none_or(|g| e.genres.iter().flatten().any(|x| x == g))
                    && needle
                        .as_deref()
                        .is_none_or(|n| caseless_key(&e.name).contains(n))
            })
            .collect();
        let scope_id = scope(&serde_json::json!([
            "homebrew", platform, text, kind, genre
        ]));
        self.homebrew_page(request, &q, &entries, &scope_id)
    }

    /// `GET <base>/v1/homebrew/{id}` (SPEC.md § 8.1): the entry, with its manifests.
    fn handle_homebrew(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        if !is_homebrew_id(id) {
            return Err(Problem::not_found("No such homebrew."));
        }
        let mut found: Vec<Homebrew> = self
            .homebrew_of(request, caller)?
            .into_iter()
            .filter(|e| e.id == id && platform.as_deref().is_none_or(|p| e.platform == p))
            .collect();
        let mut entry = one(&mut found, "homebrew")?;
        entry.schema = Some(SCHEMA);
        json_reply(request, 200, &entry)
    }

    /// `POST <base>/v1/homebrew/updates` (SPEC.md § 8.5): the entries newer than what is installed.
    fn handle_homebrew_updates(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let raw = document_within(request, super::DOCUMENT_LIMIT)?;
        let body: HomebrewUpdatesRequest = serde_json::from_value(Value::Object(raw))
            .map_err(|_| Problem::bad_request("installed is a list of {id, build}."))?;
        let platform = platform_of(request, &q, true)?.unwrap_or_default();
        if body
            .installed
            .iter()
            .any(|i| !is_homebrew_id(&i.id) || i.build < 0)
        {
            return Err(Problem::bad_request("installed is a list of {id, build}."));
        }
        let mut builds: Vec<(&str, i64)> = Vec::new();
        for i in &body.installed {
            match builds.iter_mut().find(|(id, _)| *id == i.id) {
                Some(known) => known.1 = known.1.max(i.build),
                None => builds.push((&i.id, i.build)),
            }
        }
        builds.sort_unstable();
        let newer: Vec<Homebrew> = self
            .homebrew_of(request, caller)?
            .into_iter()
            .filter(|e| {
                e.platform == platform
                    && builds
                        .iter()
                        .any(|(id, build)| *id == e.id && e.build > *build)
            })
            .collect();
        let scope_id = scope(&serde_json::json!(["updates", platform, builds]));
        self.homebrew_page(request, &q, &newer, &scope_id)
    }

    // Cheats (SPEC.md § 10).

    fn cheat_sets(&self, request: &Request) -> Result<Vec<CheatSet>, Problem> {
        self.lib.cheats().map_err(|e| self.fail(request, e))
    }

    /// `GET <base>/v1/cheats`.
    fn handle_cheats(&self, request: &Request, caller: &Caller) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let title_id = q.get("title_id").map(String::as_str);
        let build_id = q.get("build_id").map(String::as_str);
        if title_id.is_some_and(|t| !CORE_ID.is_match(t)) {
            return Err(Problem::bad_request(
                "title_id is 1 to 128 letters, digits, '.', '_' and '-'.",
            ));
        }
        if build_id.is_some_and(|b| !BUILD_ID.is_match(b)) {
            return Err(Problem::bad_request(
                "build_id is 1 to 64 letters, digits, '.', '_' and '-'.",
            ));
        }
        let hider = self.hider(request, caller)?;
        let mut sets: Vec<CheatSet> = self
            .cheat_sets(request)?
            .into_iter()
            .filter(|c| {
                !hider.hides(&c.platform, &c.title_id)
                    && platform.as_deref().is_none_or(|p| c.platform == p)
                    && title_id.is_none_or(|t| c.title_id == t)
                    && build_id.is_none_or(|b| c.build_id.as_deref() == Some(b))
            })
            .collect();
        sets.sort_by_cached_key(|c| {
            (
                c.platform.clone(),
                c.title_id.clone(),
                c.build_id.clone().unwrap_or_default(),
                caseless_key(c.source.as_deref().unwrap_or("")),
                c.id.clone(),
            )
        });
        json_reply(
            request,
            200,
            &CheatSets {
                schema: SCHEMA,
                cheats: sets,
                ..CheatSets::default()
            },
        )
    }

    /// `GET <base>/v1/cheats/{id}`: the set's text, as a file (SPEC.md § 6.6).
    fn handle_cheat_text(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let hider = self.hider(request, caller)?;
        let known = self.cheat_sets(request)?.iter().any(|c| {
            c.id == id
                && platform.as_deref().is_none_or(|p| c.platform == p)
                && !hider.hides(&c.platform, &c.title_id)
        });
        if !known {
            return Err(Problem::not_found("No such cheat set."));
        }
        let file = self.lib.cheat_file(id).map_err(|e| self.fail(request, e))?;
        self.serve_file(request, &file)
    }

    /// A cheat set to write, checked (SPEC.md § 10, § 13, Annex A): its
    /// platform, title and build in the profile's forms, its source and note,
    /// its text within 1 MiB and in the platform's format.
    fn cheat_draft(request: &Request) -> Result<CheatDraft, Problem> {
        let raw = document_within(request, BODY_LIMIT)?;
        let write: CheatWrite = serde_json::from_value(Value::Object(raw)).map_err(|_| {
            Problem::bad_request("A cheat set is {schema, platform, title_id, build_id, text, …}.")
        })?;
        if !PLATFORM.is_match(&write.platform) {
            return Err(Problem::bad_request(
                "platform is a platform's name (SPEC.md § 4.3).",
            ));
        }
        let known = profile(&write.platform);
        let cheats = known.and_then(|p| p.cheats.as_ref());
        if known.is_some() && cheats.is_none() {
            return Err(Problem::bad_request(&format!(
                "{} has no cheats (Annex A).",
                write.platform
            )));
        }
        if !title_id_ok(&write.platform, &write.title_id) {
            return Err(Problem::bad_request(&format!(
                "title_id is not a title id of {}.",
                write.platform
            )));
        }
        if let Some(form) = cheats.and_then(|c| c.build_id.as_ref())
            && !write.build_id.as_deref().is_some_and(|b| form.is_match(b))
        {
            return Err(Problem::bad_request(&format!(
                "build_id is the game's build, in {}'s form (Annex A).",
                write.platform
            )));
        }
        if write
            .build_id
            .as_deref()
            .is_some_and(|b| !BUILD_ID.is_match(b))
        {
            return Err(Problem::bad_request(
                "build_id is 1 to 64 letters, digits, '.', '_' and '-'.",
            ));
        }
        let source = write.source.unwrap_or_else(|| "Lantern".to_owned());
        if !source_ok(&source) {
            return Err(Problem::bad_request(
                "source is 1 to 64 letters, digits, spaces and . ' ( ) -, a letter or a digit first.",
            ));
        }
        if let Some(note) = &write.note
            && (printable(note, NOTE) != *note || note.contains('\n'))
        {
            return Err(Problem::bad_request(
                "note: 120 bytes at most, without control characters.",
            ));
        }
        if write.text.len() > CHEAT_SET {
            return Err(Problem::new(
                413,
                "too_large",
                &format!("A cheat set is {CHEAT_SET} bytes at most (SPEC.md § 13)."),
            ));
        }
        if write
            .text
            .chars()
            .any(|c| (c < ' ' && !matches!(c, '\t' | '\r' | '\n')) || c == '\u{7f}')
        {
            return Err(Problem::bad_request("text has a control character."));
        }
        match cheats.map(|c| c.format) {
            Some("atmosphere" | "gateshark") => {
                if let Some(bad) = write.text.lines().position(|l| !cheat_line_ok(l)) {
                    return Err(Problem::bad_request(&format!(
                        "line {} is neither a [name] nor words of 8 hex digits (Annex A).",
                        bad + 1
                    )));
                }
            }
            Some("json") if serde_json::from_str::<Value>(&write.text).is_err() => {
                return Err(Problem::bad_request("text is a set in JSON (Annex A)."));
            }
            _ => {}
        }
        Ok(CheatDraft {
            platform: write.platform,
            title_id: write.title_id,
            build_id: write.build_id,
            source,
            note: write.note,
            text: write.text,
        })
    }

    /// `POST <base>/v1/cheats` (SPEC.md § 10): 201 with the new set, 409 for one that exists.
    fn handle_cheat_post(&self, request: &Request) -> Result<Reply, Problem> {
        query(request)?;
        let draft = Self::cheat_draft(request)?;
        let _only_one = self
            .cheats_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(same) = self.cheat_sets(request)?.iter().find(|c| {
            c.platform == draft.platform
                && c.title_id == draft.title_id
                && c.build_id == draft.build_id
                && c.source.as_deref() == Some(draft.source.as_str())
        }) {
            return Err(Problem::new(
                409,
                "conflict",
                &format!(
                    "This set exists, {}: PUT replaces it (SPEC.md § 10).",
                    same.id
                ),
            ));
        }
        let mut made = self
            .lib
            .write_cheat(draft, None)
            .map_err(|e| self.fail(request, e))?;
        made.schema = Some(SCHEMA);
        json_reply(request, 201, &made)
    }

    /// `PUT` and `DELETE <base>/v1/cheats/{id}` (SPEC.md § 10): 204.
    fn handle_cheat_write(&self, request: &Request, id: &str) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let _only_one = self
            .cheats_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let found = self
            .cheat_sets(request)?
            .into_iter()
            .find(|c| c.id == id && platform.as_deref().is_none_or(|p| c.platform == p))
            .ok_or_else(|| Problem::not_found("No such cheat set."))?;
        if request.method == "DELETE" {
            self.lib
                .delete_cheat(&found.id)
                .map_err(|e| self.fail(request, e))?;
            return Ok(no_content(request));
        }
        let draft = Self::cheat_draft(request)?;
        if (
            &draft.platform,
            &draft.title_id,
            &draft.build_id,
            Some(&draft.source),
        ) != (
            &found.platform,
            &found.title_id,
            &found.build_id,
            found.source.as_ref(),
        ) {
            return Err(Problem::bad_request(
                "PUT replaces a set's text and note; its platform, title, build and source stay.",
            ));
        }
        self.lib
            .write_cheat(draft, Some(&found.id))
            .map_err(|e| self.fail(request, e))?;
        Ok(no_content(request))
    }
}

/// The one item found by id; 404 for none and 400 when several platforms have it (SPEC.md § 4.3).
fn one<T>(found: &mut Vec<T>, what: &str) -> Result<T, Problem> {
    match found.len() {
        0 => Err(Problem::not_found(&format!(
            "No such {what} on this server."
        ))),
        1 => found
            .pop()
            .ok_or_else(|| Problem::not_found(&format!("No such {what} on this server."))),
        _ => Err(Problem::bad_request(
            "Several platforms have it: name one (Lantern-Platform).",
        )),
    }
}
