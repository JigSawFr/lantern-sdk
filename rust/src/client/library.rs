//! The library and its titles (SPEC.md § 6, § 7): changes, sections, titles,
//! apps and what a device is missing.

use super::{
    AppsPage, Call, Changes, Client, Error, MISSING_WANTS, Result, SCHEMA, Sections, Title,
    TitleChanges, Titles, Transport, check_id, document, json, quote, set,
};

/// Options of a list.
#[derive(Debug, Clone, Default)]
pub struct AppsOptions {
    /// The platform, when it is not the client's.
    pub platform: Option<String>,
    /// Items per page.
    pub page_size: Option<u32>,
    /// The cursor of the page to read.
    pub cursor: Option<String>,
    /// `type`: `base`, `update`, `dlc`.
    pub kind: Option<String>,
    /// `title_id`.
    pub title_id: Option<String>,
    /// `q`, a search.
    pub q: Option<String>,
    /// `sort`: `name`, `added` or `release`.
    pub sort: Option<String>,
    /// `format`.
    pub format: Option<String>,
}

/// Options of `missing`.
#[derive(Debug, Clone, Default)]
pub struct MissingOptions {
    /// The platform, when it is not the client's.
    pub platform: Option<String>,
    /// Items per page.
    pub page_size: Option<u32>,
    /// The cursor.
    pub cursor: Option<String>,
    /// The formats the device reads.
    pub formats: Vec<String>,
    /// What the device satisfies.
    pub satisfies: Vec<String>,
}

impl<T: Transport> Client<T> {
    /// What changed in the library since `since` (SPEC.md § 6.4). Without a
    /// token, no apps and the current token. An old token is a `Gone`: read
    /// the library again.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn changes(&mut self, since: Option<&str>, platform: Option<&str>) -> Result<Changes> {
        let mut call = Call::get("changes", "/changes");
        call.query = Self::platform_query(platform);
        if let Some(token) = since {
            call.query.push(("since".to_owned(), token.to_owned()));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "changes")
    }

    /// The shelves the server curates (SPEC.md § 6.5).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn sections(&mut self) -> Result<Sections> {
        let call = Call::get("sections", "/sections");
        let reply = self.send(&call)?;
        document(&reply.body, "sections")
    }

    // Titles (SPEC.md § 7).

    /// One title (SPEC.md § 7.1), for `platform` or the client's own.
    ///
    /// # Errors
    ///
    /// When `title_id` is not one, or any error of the exchange.
    pub fn title(&mut self, title_id: &str, platform: Option<&str>) -> Result<Title> {
        check_id(title_id, "title_id")?;
        let path = format!("/titles/{}", quote(title_id));
        let mut call = Call::get("title", &path);
        call.query = Self::platform_query(platform);
        let reply = self.send(&call)?;
        document(&reply.body, "title")
    }

    /// Many titles at once (SPEC.md § 7.2): the ones the server has and the
    /// ids it does not know.
    ///
    /// # Errors
    ///
    /// When there are none, more than 100, or an id is not one; or any error
    /// of the exchange.
    pub fn titles(&mut self, ids: &[&str], platform: Option<&str>) -> Result<Titles> {
        if ids.is_empty() || ids.len() > crate::limits::TITLES_AT_ONCE {
            return Err(Error::field(
                "titles are asked for 1 to 100 ids at a time (SPEC.md § 7.2)",
                "ids",
            ));
        }
        for id in ids {
            check_id(id, "ids")?;
        }
        let mut call = Call::get("titles", "/titles");
        call.query = Self::platform_query(platform);
        call.query.push(("ids".to_owned(), ids.join(",")));
        let reply = self.send(&call)?;
        document(&reply.body, "titles")
    }

    /// The titles added, changed or removed since `since` (SPEC.md § 7.3).
    /// `more` says to ask again with the new token.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn title_changes(
        &mut self,
        since: Option<&str>,
        platform: Option<&str>,
    ) -> Result<TitleChanges> {
        let mut call = Call::get("title changes", "/titles/changes");
        call.query = Self::platform_query(platform);
        if let Some(token) = since {
            call.query.push(("since".to_owned(), token.to_owned()));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "title changes")
    }

    /// One page of apps; `next` is the cursor of the following page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn apps(&mut self, options: &AppsOptions) -> Result<AppsPage> {
        if let Some(sort) = &options.sort
            && !["name", "added", "release"].contains(&sort.as_str())
        {
            return Err(Error::field("sort is name, added or release", "sort"));
        }
        let mut call = Call::get("apps", "/apps");
        call.query = Self::platform_query(options.platform.as_deref());
        call.query
            .extend(Self::listing(options.page_size, options.cursor.as_deref()));
        for (name, value) in [
            ("type", &options.kind),
            ("title_id", &options.title_id),
            ("q", &options.q),
            ("sort", &options.sort),
            ("format", &options.format),
        ] {
            if let Some(v) = value {
                call.query.push((name.to_owned(), v.clone()));
            }
        }
        let reply = self.send(&call)?;
        document(&reply.body, "apps")
    }

    /// Every app, page by page. An expired cursor is a `Gone`: read the list
    /// again from its start.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a server that gives the same cursor twice, or
    /// one that never stops giving pages.
    pub fn all_apps(
        &mut self,
        options: &AppsOptions,
    ) -> Result<Vec<crate::generated::models::App>> {
        let mut options = options.clone();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        loop {
            if seen.len() >= crate::limits::PAGES {
                return Err(Error::UnexpectedResponse {
                    message: "apps: the server gave more pages than a client follows".to_owned(),
                    status: None,
                });
            }
            let page = self.apps(&options)?;
            out.extend(page.items);
            let Some(next) = page.next else {
                return Ok(out);
            };
            if !seen.insert(next.clone()) {
                return Err(Error::UnexpectedResponse {
                    message: "apps: the server gave the same cursor twice".to_owned(),
                    status: None,
                });
            }
            options.cursor = Some(next);
        }
    }

    /// What the device is missing (SPEC.md § 6.3): `installed` as
    /// `(app_id, version_code)`, `want` among `base`, `update`, `dlc`.
    ///
    /// # Errors
    ///
    /// When the request is not one the specification allows, or any error of
    /// the exchange.
    pub fn missing(
        &mut self,
        installed: &[(String, i64)],
        want: &[&str],
        options: &MissingOptions,
    ) -> Result<AppsPage> {
        if options.platform.is_none() && self.options.platform.is_none() {
            return Err(Error::field(
                "what is missing needs a platform (SPEC.md § 4.3)",
                "platform",
            ));
        }
        let mut wants: Vec<&str> = Vec::new();
        for w in want {
            if !wants.contains(w) {
                wants.push(w);
            }
        }
        if wants.is_empty() || wants.iter().any(|w| !MISSING_WANTS.contains(w)) {
            return Err(Error::field("want lists base, update or dlc", "want"));
        }
        let mut body = json!({
            "schema": SCHEMA,
            "installed": installed
                .iter()
                .map(|(id, code)| json!({ "app_id": id, "version_code": code }))
                .collect::<Vec<_>>(),
            "want": wants,
        });
        if !options.formats.is_empty() {
            set(&mut body, "formats", json!(options.formats));
        }
        if !options.satisfies.is_empty() {
            set(&mut body, "satisfies", json!(options.satisfies));
        }
        let mut call = Call::get("missing", "/apps/missing");
        call.method = "POST";
        call.query = Self::platform_query(options.platform.as_deref());
        call.query
            .extend(Self::listing(options.page_size, options.cursor.as_deref()));
        call.body = Some(serde_json::to_vec(&body).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        let reply = self.send(&call)?;
        document(&reply.body, "missing")
    }
}
