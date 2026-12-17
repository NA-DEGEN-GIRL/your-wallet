//! The in-app browser's visited sites (2026-12-17, spec/15 §7.1, §18 144; spec/02 §5.3
//! `android_browser_history`). Android only: the address bar suggests the sites the person opened
//! before, and each one can be taken off again (a mistyped address stays out of the list).
//!
//! An entry is an origin only (`https://host[:port]`, spec/05 §4.7 by `BrowserOrigin::parse`),
//! never a path, a query or a title: what a person reads on a site is not kept, only that the
//! site was opened. `http` is never taken (the localhost toggle lasts one process, spec/15 §18 106
//! (9)), nor an `https` host that names this device (`localhost`, a loopback or numeric literal:
//! `crate::explain::config::local_host`). The list holds at most [`MAX_VISITS`] origins, each
//! once, newest first; a visit of an origin already there moves it to the top. Like the bookmarks
//! (`crate::browser::bookmark`) it lives only in the sealed meta, never in `settings.json`, a
//! log, a `Debug` line or a file of `:browser`.

use core::fmt;

use yw_core::policy::BrowserOrigin;

/// The most visited origins the meta keeps.
pub const MAX_VISITS: usize = 100;

/// A checked visited origin. `Debug` prints the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct Visit(String);

impl Visit {
    /// The origin (`https://host[:port]`).
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Visit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Visit")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Checks `text` as a visited origin ([module docs](self)): an `https` origin by spec/05 §4.7,
/// exactly as serialized (no path, no `:443`, a lowercase host), whose host does not name this
/// device; `None` for anything else.
#[must_use]
pub fn check_origin(text: &str) -> Option<Visit> {
    let origin = BrowserOrigin::parse(text)?;
    (!origin.is_http()
        && origin.as_str() == text
        && !crate::explain::config::local_host(origin.host()))
    .then(|| Visit(text.to_owned()))
}

/// What [`History::record`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Put at the top (new, or moved up from further down; the oldest dropped past
    /// [`MAX_VISITS`]).
    Changed,
    /// Already the newest (nothing changed).
    Same,
    /// The meta holds a list this build cannot read; it is kept as it is (nothing changed).
    Unreadable,
}

/// The visited origins (meta `android_browser_history`): at most [`MAX_VISITS`], each once,
/// newest first. `Debug` prints the count only.
///
/// A meta value this build cannot read (a later build's larger limit or another entry shape, or
/// a damaged value) is kept as it was read ([`Self::from_meta`], [`Self::meta_value`]) and
/// written back unchanged, as the bookmarks' (spec/02 §5.3): while it is kept the list suggests
/// nothing and [`Self::record`] refuses; only [`Self::clear`] (the person's `방문 기록 지우기`,
/// or the site-data wipe) drops it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct History {
    list: Vec<Visit>,
    /// The meta value as read when this build cannot read it (never drawn, logged or printed).
    unread: Option<yw_json::Value>,
}

impl History {
    /// The list from its meta value (an array of origin strings, newest first); `None` when any
    /// entry is not a visited origin, an entry repeats or there are more than [`MAX_VISITS`].
    #[must_use]
    pub fn from_json(value: &yw_json::Value) -> Option<Self> {
        let items = value.as_array()?;
        if items.len() > MAX_VISITS {
            return None;
        }
        let mut history = Self::default();
        for item in items {
            let visit = check_origin(item.as_str()?)?;
            if history.list.contains(&visit) {
                return None;
            }
            history.list.push(visit);
        }
        Some(history)
    }

    /// The list from the meta key's value: [`Self::from_json`], or, when this build cannot read
    /// it, no entry with the value kept as read ([`Self::is_unread`]).
    #[must_use]
    pub fn from_meta(value: &yw_json::Value) -> Self {
        Self::from_json(value).unwrap_or_else(|| Self {
            list: Vec::new(),
            unread: Some(value.clone()),
        })
    }

    /// What the meta key holds: the value as read when this build could not read it, else the
    /// list; `None` (no key) for an empty list.
    #[must_use]
    pub fn meta_value(&self) -> Option<yw_json::Value> {
        if let Some(unread) = &self.unread {
            return Some(unread.clone());
        }
        (!self.list.is_empty()).then(|| self.to_json())
    }

    /// Whether the meta holds a list this build cannot read (kept as it is).
    #[must_use]
    pub const fn is_unread(&self) -> bool {
        self.unread.is_some()
    }

    /// The meta value (an array of origin strings, newest first).
    #[must_use]
    pub fn to_json(&self) -> yw_json::Value {
        yw_json::Value::Array(
            self.list
                .iter()
                .map(|visit| yw_json::Value::String(visit.0.clone()))
                .collect(),
        )
    }

    /// Puts `visit` at the top: a new origin goes first (the oldest goes past [`MAX_VISITS`]),
    /// one already there moves up; nothing changes while a list this build cannot read is kept.
    pub fn record(&mut self, visit: Visit) -> RecordOutcome {
        if self.unread.is_some() {
            return RecordOutcome::Unreadable;
        }
        if self.list.first() == Some(&visit) {
            return RecordOutcome::Same;
        }
        self.list.retain(|kept| *kept != visit);
        self.list.insert(0, visit);
        self.list.truncate(MAX_VISITS);
        RecordOutcome::Changed
    }

    /// Takes `origin` off the list; whether it was there.
    pub fn remove(&mut self, origin: &str) -> bool {
        let before = self.list.len();
        self.list.retain(|visit| visit.0 != origin);
        self.list.len() != before
    }

    /// Empties the list, a kept value this build cannot read included (the person asked for
    /// it); whether anything was there.
    pub fn clear(&mut self) -> bool {
        let any = !self.list.is_empty() || self.unread.is_some();
        self.list.clear();
        self.unread = None;
        any
    }

    /// The origins, newest first.
    pub fn iter(&self) -> impl Iterator<Item = &Visit> {
        self.list.iter()
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

impl fmt::Debug for History {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("History")
            .field("count", &self.list.len())
            .field("unread", &self.unread.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{History, MAX_VISITS, RecordOutcome, check_origin};

    fn visit(origin: &str) -> super::Visit {
        check_origin(origin).unwrap()
    }

    /// An https origin exactly as serialized, never http, a path or this device.
    #[test]
    fn only_https_origins_of_other_hosts_are_kept() {
        for good in [
            "https://app.example",
            "https://app.example:8443",
            "https://my_host.example",
            "https://10.0.2.2:8443",
            "https://xn--bcher-kva.example",
        ] {
            assert_eq!(
                check_origin(good).map(|v| v.origin().to_owned()),
                Some(good.to_owned())
            );
        }
        for bad in [
            "",
            "https://app.example/",
            "https://app.example/path",
            "https://app.example?x=1",
            "https://app.example:443",
            "https://App.example",
            "https://user@app.example",
            "http://localhost:5173",
            "http://127.0.0.1",
            "http://app.example",
            "https://localhost",
            "https://x.localhost",
            "https://127.0.0.1",
            "https://127.1",
            "https://0x7f.1",
            "https://2130706433",
            "https://[::1]",
            "https://x.walletconnect.invalid",
            "wc:abc@2",
            "javascript:alert(1)",
            " https://app.example",
            "https://bücher.example",
        ] {
            assert!(check_origin(bad).is_none(), "{bad:?}");
        }
    }

    /// Newest first, each once, a revisit moves up, at most 100; `Debug` names no origin.
    #[test]
    fn the_list_is_newest_first_unique_and_bounded() {
        let mut history = History::default();
        assert_eq!(
            history.record(visit("https://a.example")),
            RecordOutcome::Changed
        );
        assert_eq!(
            history.record(visit("https://b.example")),
            RecordOutcome::Changed
        );
        assert_eq!(
            history.record(visit("https://b.example")),
            RecordOutcome::Same
        );
        assert_eq!(
            history.record(visit("https://a.example")),
            RecordOutcome::Changed
        );
        let order: Vec<&str> = history.iter().map(super::Visit::origin).collect();
        assert_eq!(order, ["https://a.example", "https://b.example"]);
        for index in 0..MAX_VISITS + 5 {
            let _ = history.record(visit(&format!("https://site{index}.example")));
        }
        assert_eq!(history.len(), MAX_VISITS);
        assert_eq!(
            history.iter().next().map(super::Visit::origin),
            Some("https://site104.example")
        );
        assert!(!history.iter().any(|v| v.origin() == "https://a.example"));
        assert!(history.remove("https://site104.example"));
        assert!(!history.remove("https://site104.example"));
        assert_eq!(history.len(), MAX_VISITS - 1);
        let debug = format!("{history:?} {:?}", visit("https://site1.example"));
        assert!(!debug.contains("site"), "{debug}");
        assert_eq!(
            History::from_json(&history.to_json()),
            Some(history.clone())
        );
        assert!(history.clear());
        assert!(history.is_empty());
        assert!(!history.clear());
        assert_eq!(history.meta_value(), None);
    }

    /// A value this build cannot read is kept as read, suggests nothing and refuses a record;
    /// only a clear drops it.
    #[test]
    fn an_unreadable_value_is_kept_until_cleared() {
        let limits = yw_json::Limits {
            max_bytes: 64 * 1024,
            max_depth: 4,
            max_nodes: 512,
            max_items: 256,
        };
        let over = (0..=MAX_VISITS)
            .map(|index| format!("\"https://site{index}.example\""))
            .collect::<Vec<_>>()
            .join(",");
        for bad in [
            format!("[{over}]"),
            r#"["https://a.example","https://a.example"]"#.to_owned(),
            r#"["https://a.example/"]"#.to_owned(),
            r#"["http://localhost:5173"]"#.to_owned(),
            r#"[{"origin":"https://a.example"}]"#.to_owned(),
            r#""https://a.example""#.to_owned(),
        ] {
            let value = yw_json::parse(bad.as_bytes(), &limits).unwrap();
            assert_eq!(History::from_json(&value), None, "{bad}");
            let mut kept = History::from_meta(&value);
            assert!(kept.is_unread() && kept.is_empty(), "{bad}");
            assert_eq!(kept.meta_value(), Some(value.clone()));
            assert_eq!(
                kept.record(visit("https://new.example")),
                RecordOutcome::Unreadable
            );
            assert!(!kept.remove("https://a.example"));
            assert_eq!(kept.meta_value(), Some(value.clone()));
            assert!(!format!("{kept:?}").contains("example"));
            assert!(kept.clear());
            assert!(!kept.is_unread());
            assert_eq!(kept.meta_value(), None);
        }
    }
}
