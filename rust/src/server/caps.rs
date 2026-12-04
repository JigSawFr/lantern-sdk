//! What a rating cap hides (SPEC.md § 5.6): the titles above a token's cap,
//! their apps, their cheat sets and each homebrew above it, everywhere. A
//! title the library does not describe is unrated.

use std::collections::HashMap;

use super::auth::Caller;
use super::{Library, LibraryError, Problem, Request, Server};
use crate::generated::models::{App, Homebrew, Rating, RatingCap};
use crate::ratings::hidden_by_cap;

/// Whether a caller's cap hides a title, by its platform and id.
pub(super) struct Hider {
    cap: Option<RatingCap>,
    rated: HashMap<(String, String), Vec<Rating>>,
}

impl Hider {
    /// Whether the title (`platform`, `title_id`), its apps and its cheat sets are hidden.
    pub(super) fn hides(&self, platform: &str, title_id: &str) -> bool {
        self.cap.as_ref().is_some_and(|cap| {
            let ratings = self
                .rated
                .get(&(platform.to_owned(), title_id.to_owned()))
                .map_or(&[][..], Vec::as_slice);
            hidden_by_cap(ratings, Some(cap))
        })
    }

    /// Whether what has `ratings` (a title's sheet, a homebrew's) is hidden.
    pub(super) fn hides_rated(&self, ratings: Option<&[Rating]>) -> bool {
        hidden_by_cap(ratings.unwrap_or(&[]), self.cap.as_ref())
    }

    /// Whether the homebrew `entry` is hidden.
    pub(super) fn hides_homebrew(&self, entry: &Homebrew) -> bool {
        self.hides_rated(entry.ratings.as_deref())
    }
}

impl Hider {
    /// The cap as a filter, read from the library's titles.
    pub(super) fn read(lib: &dyn Library, cap: Option<RatingCap>) -> Result<Self, LibraryError> {
        let mut rated = HashMap::new();
        if cap.is_some() && lib.offers("titles") {
            for title in lib.titles(&[])? {
                rated.insert(
                    (title.platform, title.title_id),
                    title.ratings.unwrap_or_default(),
                );
            }
        }
        Ok(Self { cap, rated })
    }
}

impl Server {
    /// The cap of `caller` as a filter, read from the library's titles.
    pub(super) fn hider(&self, request: &Request, caller: &Caller) -> Result<Hider, Problem> {
        Hider::read(self.lib.as_ref(), caller.rating_cap.clone()).map_err(|e| self.fail(request, e))
    }

    /// The library's apps but those of a title the caller's cap hides.
    pub(super) fn visible_apps(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Vec<App>, Problem> {
        let mut apps = self.apps(request)?;
        if caller.rating_cap.is_some() {
            let hider = self.hider(request, caller)?;
            apps.retain(|a| !hider.hides(&a.platform, &a.title_id));
        }
        Ok(apps)
    }

    /// Whether the file `id` is a hidden app's or a hidden homebrew's.
    pub(super) fn file_hidden(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<bool, Problem> {
        if caller.rating_cap.is_none() {
            return Ok(false);
        }
        let hider = self.hider(request, caller)?;
        let tail = format!("/files/{id}");
        if self
            .apps(request)?
            .iter()
            .any(|a| a.file.ends_with(&tail) && hider.hides(&a.platform, &a.title_id))
        {
            return Ok(true);
        }
        if self.lib.offers("homebrew") {
            let entries = self.lib.homebrew(&[]).map_err(|e| self.fail(request, e))?;
            return Ok(entries.iter().filter(|e| hider.hides_homebrew(e)).any(|e| {
                std::iter::once(&e.package)
                    .chain(e.packages.iter().flatten())
                    .any(|p| p.file.ends_with(&tail))
            }));
        }
        Ok(false)
    }
}
