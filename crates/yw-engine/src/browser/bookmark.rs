//! The in-app browser's bookmarks (2026-12-07 A4-11, spec/15 §7.1, §18 65, §18 111; spec/02
//! §5.3 `android_browser_bookmarks`). Android only: what a person visits is private, so the list
//! lives in the sealed meta, never in `settings.json`, a log, a `Debug` line or a Java file.
//!
//! A bookmark is one URL, checked here by the address bar's rules for `https` ([`check_url`]):
//! the origin by spec/05 §4.7 (`BrowserOrigin::parse`: a lowercase host of letters, digits, `-`
//! and `_`, no user name, no IPv6 literal, no `:443`), the rest graphic ASCII without a
//! backslash, at most [`URL_MAX`] bytes. `http` is never taken, not even a loopback address
//! while the localhost toggle is on (that toggle lasts one process, spec/15 §18 106 (9); a
//! bookmark outlives it). The list holds at most [`MAX_BOOKMARKS`] URLs, each once. There is no
//! title: the screen draws the URL itself, so no page text ever reaches the wallet's screen
//! (spec/15 §7.1: page text appears only in a page dialog's body and a download's file name).

use core::fmt;

use yw_core::policy::BrowserOrigin;

/// The most bookmarks the meta keeps.
pub const MAX_BOOKMARKS: usize = 50;
/// The longest bookmark URL in bytes (ASCII).
pub const URL_MAX: usize = 2_048;

/// Why a URL is not a bookmark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookmarkError {
    /// Empty, longer than [`URL_MAX`], or a byte that is not graphic ASCII (a space, a control,
    /// a non-ASCII character) or a backslash.
    Shape,
    /// Not `https://`.
    Scheme,
    /// The origin fails spec/05 §4.7 (a user name, an upper-case or empty host, a bad port).
    Origin,
}

/// A checked bookmark URL (its origin `https`, spec/05 §4.7). `Debug` prints the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct Bookmark(String);

impl Bookmark {
    /// The URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Bookmark {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bookmark")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Checks `text` as a bookmark URL ([module docs](self)); the URL is kept as given.
///
/// # Errors
///
/// [`BookmarkError`] when it is not one.
pub fn check_url(text: &str) -> Result<Bookmark, BookmarkError> {
    if text.is_empty()
        || text.len() > URL_MAX
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
    {
        return Err(BookmarkError::Shape);
    }
    let Some(rest) = text.strip_prefix("https://") else {
        return Err(BookmarkError::Scheme);
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end).ok_or(BookmarkError::Origin)?;
    match BrowserOrigin::parse(&format!("https://{authority}")) {
        Some(origin) if !origin.is_http() => Ok(Bookmark(text.to_owned())),
        _ => Err(BookmarkError::Origin),
    }
}

/// The bookmark list (meta `android_browser_bookmarks`): at most [`MAX_BOOKMARKS`] checked URLs,
/// each once, in the order they were added. `Debug` prints the count only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bookmarks(Vec<Bookmark>);

/// What [`Bookmarks::add`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddOutcome {
    /// Added at the end.
    Added,
    /// The URL was already there (nothing changed).
    Exists,
    /// The list is full (nothing changed).
    Full,
}

impl Bookmarks {
    /// The list from its meta value (an array of URL strings); `None` when any entry is not a
    /// bookmark URL, an entry repeats or there are more than [`MAX_BOOKMARKS`].
    #[must_use]
    pub fn from_json(value: &yw_json::Value) -> Option<Self> {
        let items = value.as_array()?;
        if items.len() > MAX_BOOKMARKS {
            return None;
        }
        let mut list = Self::default();
        for item in items {
            let bookmark = check_url(item.as_str()?).ok()?;
            if list.0.contains(&bookmark) {
                return None;
            }
            list.0.push(bookmark);
        }
        Some(list)
    }

    /// The meta value (an array of URL strings).
    #[must_use]
    pub fn to_json(&self) -> yw_json::Value {
        yw_json::Value::Array(
            self.0
                .iter()
                .map(|bookmark| yw_json::Value::String(bookmark.0.clone()))
                .collect(),
        )
    }

    /// Adds `bookmark` at the end unless it is there or the list is full.
    pub fn add(&mut self, bookmark: Bookmark) -> AddOutcome {
        if self.0.contains(&bookmark) {
            AddOutcome::Exists
        } else if self.0.len() >= MAX_BOOKMARKS {
            AddOutcome::Full
        } else {
            self.0.push(bookmark);
            AddOutcome::Added
        }
    }

    /// Removes and returns the bookmark at `index` (`None`: no such row).
    pub fn remove(&mut self, index: usize) -> Option<Bookmark> {
        (index < self.0.len()).then(|| self.0.remove(index))
    }

    /// The bookmark at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Bookmark> {
        self.0.get(index)
    }

    /// The bookmarks in order.
    pub fn iter(&self) -> impl Iterator<Item = &Bookmark> {
        self.0.iter()
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Bookmarks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bookmarks")
            .field("count", &self.0.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{AddOutcome, BookmarkError, Bookmarks, MAX_BOOKMARKS, URL_MAX, check_url};

    /// The address bar's https rules (spec/15 §7.1 A4-8, spec/05 §4.7), and nothing else.
    #[test]
    fn only_https_urls_with_a_valid_origin_are_bookmarks() {
        for good in [
            "https://example.com",
            "https://example.com/",
            "https://app.uniswap.org/swap?chain=base#top",
            "https://my_host.example:8443/a/b",
            "https://10.0.2.2:8443/test-dapp/",
            "https://xn--bcher-kva.example/",
        ] {
            assert_eq!(
                check_url(good).map(|b| b.url().to_owned()),
                Ok(good.to_owned())
            );
        }
        for (bad, why) in [
            ("", BookmarkError::Shape),
            ("http://example.com/", BookmarkError::Scheme),
            ("http://localhost:5173/", BookmarkError::Scheme),
            ("http://127.0.0.1:5173/", BookmarkError::Scheme),
            ("HTTPS://example.com/", BookmarkError::Scheme),
            ("javascript:alert(1)", BookmarkError::Scheme),
            ("data:text/html,x", BookmarkError::Scheme),
            ("file:///sdcard/x", BookmarkError::Scheme),
            ("intent://x#Intent;end", BookmarkError::Scheme),
            ("wc:abc@2", BookmarkError::Scheme),
            ("https://user@example.com/", BookmarkError::Origin),
            ("https://user:pass@example.com/", BookmarkError::Origin),
            ("https://Example.com/", BookmarkError::Origin),
            ("https://example.com:443/", BookmarkError::Origin),
            ("https://example.com:0/", BookmarkError::Origin),
            ("https://example.com:99999/", BookmarkError::Origin),
            ("https://[::1]/", BookmarkError::Origin),
            ("https:///path", BookmarkError::Origin),
            ("https://exa mple.com/", BookmarkError::Shape),
            ("https://example.com/a b", BookmarkError::Shape),
            ("https://example.com\\@evil.example/", BookmarkError::Shape),
            ("https://example.com/\u{202e}moc", BookmarkError::Shape),
            ("https://bücher.example/", BookmarkError::Shape),
            ("https://example.com/\n", BookmarkError::Shape),
        ] {
            assert_eq!(
                check_url(bad).map(|b| b.url().to_owned()),
                Err(why),
                "{bad:?}"
            );
        }
        let long = format!("https://example.com/{}", "a".repeat(URL_MAX - 20));
        assert_eq!(long.len(), URL_MAX);
        assert!(check_url(&long).is_ok());
        assert_eq!(
            check_url(&format!("{long}a")).map(|b| b.url().to_owned()),
            Err(BookmarkError::Shape)
        );
    }

    /// The list's bounds: no repeat, at most 50; a meta value that breaks either, or holds one
    /// bad URL, is no list. `Debug` names no URL.
    #[test]
    fn the_list_is_bounded_and_debug_shows_the_count_only() {
        let mut list = Bookmarks::default();
        for index in 0..MAX_BOOKMARKS {
            let url = format!("https://site{index}.example/");
            assert_eq!(list.add(check_url(&url).unwrap()), AddOutcome::Added);
        }
        assert_eq!(
            list.add(check_url("https://site0.example/").unwrap()),
            AddOutcome::Exists
        );
        assert_eq!(
            list.add(check_url("https://one-more.example/").unwrap()),
            AddOutcome::Full
        );
        assert_eq!(list.len(), MAX_BOOKMARKS);
        let debug = format!("{list:?} {:?}", list.get(0).unwrap());
        assert!(!debug.contains("site0"), "{debug}");
        assert!(!debug.contains("https"), "{debug}");
        assert_eq!(Bookmarks::from_json(&list.to_json()), Some(list.clone()));
        let mut over = list.to_json();
        if let yw_json::Value::Array(items) = &mut over {
            items.push(yw_json::Value::String(
                "https://one-more.example/".to_owned(),
            ));
        }
        assert_eq!(Bookmarks::from_json(&over), None);
        for bad in [
            r#"["https://a.example/","https://a.example/"]"#,
            r#"["http://a.example/"]"#,
            r#"["https://user@a.example/"]"#,
            r"[1]",
            r#"{"url":"https://a.example/"}"#,
        ] {
            let limits = yw_json::Limits {
                max_bytes: 1_024,
                max_depth: 4,
                max_nodes: 64,
                max_items: 64,
            };
            let value = yw_json::parse(bad.as_bytes(), &limits).unwrap();
            assert_eq!(Bookmarks::from_json(&value), None, "{bad}");
        }
        assert_eq!(list.remove(MAX_BOOKMARKS), None);
        assert_eq!(
            list.remove(0).map(|b| b.url().to_owned()),
            Some("https://site0.example/".to_owned())
        );
        assert_eq!(list.len(), MAX_BOOKMARKS - 1);
    }
}
