use std::{
    fmt::Display,
    str::FromStr,
};

use serde::{
    Deserialize,
    Serialize,
};
use smol_str::SmolStr;

use super::ParseError;
use crate::uri::{
    Segment,
    is_query_or_fragment,
    is_segment,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelativeDidUrl {
    path:     RelativeDidUrlPath,
    query:    Option<SmolStr>,
    fragment: Option<SmolStr>,
}

impl RelativeDidUrl {
    /// Builds a [`RelativeDidUrl`] from its components.
    ///
    /// # Errors
    ///
    /// Returns an error if any component violates RFC 3986 syntax.
    pub fn new(
        path: RelativeDidUrlPath,
        query: Option<SmolStr>,
        fragment: Option<SmolStr>,
    ) -> Result<Self, ParseError> {
        if RelativeDidUrlPath::from_str(path.as_str())? != path {
            return Err(ParseError::PathVariantMismatch);
        }

        if query.as_deref().is_some_and(|v| !is_query_or_fragment(v)) {
            return Err(ParseError::Query);
        }

        if fragment
            .as_deref()
            .is_some_and(|v| !is_query_or_fragment(v))
        {
            return Err(ParseError::Fragment);
        }

        Ok(Self {
            path,
            query,
            fragment,
        })
    }

    pub(super) const fn from_parts(
        path: RelativeDidUrlPath,
        query: Option<SmolStr>,
        fragment: Option<SmolStr>,
    ) -> Self {
        Self {
            path,
            query,
            fragment,
        }
    }

    #[must_use]
    pub const fn path(&self) -> &RelativeDidUrlPath {
        &self.path
    }

    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    #[must_use]
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }
}

impl Display for RelativeDidUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.path.as_str())?;

        if let Some(ref query) = self.query {
            write!(f, "?{query}")?;
        }

        if let Some(ref fragment) = self.fragment {
            write!(f, "#{fragment}")?;
        }

        Ok(())
    }
}

impl FromStr for RelativeDidUrl {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Split fragment before query since fragments may contain '?'.
        let (rest, fragment) = match s.split_once('#') {
            Some((rest, fragment)) => (rest, Some(fragment)),
            None => (s, None),
        };

        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };

        if query.is_some_and(|v| !is_query_or_fragment(v)) {
            return Err(ParseError::Query);
        }

        if fragment.is_some_and(|v| !is_query_or_fragment(v)) {
            return Err(ParseError::Fragment);
        }

        Ok(Self {
            path:     RelativeDidUrlPath::from_str(path)?,
            query:    query.map(Into::into),
            fragment: fragment.map(Into::into),
        })
    }
}

impl Serialize for RelativeDidUrl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RelativeDidUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s)
            .map_err(|e| serde::de::Error::custom(format!("invalid relative DID URL: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RelativeDidUrlPath {
    Absolute(String),
    NoScheme(String),
    Empty,
}

impl RelativeDidUrlPath {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Absolute(s) | Self::NoScheme(s) => s,
            Self::Empty => "",
        }
    }
}

impl Display for RelativeDidUrlPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelativeDidUrlPath {
    type Err = ParseError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        if path.is_empty() {
            return Ok(Self::Empty);
        }

        if path.starts_with('/') {
            if path.starts_with("//") {
                return Err(ParseError::PathDoubleSlash);
            }

            if !path
                .split('/')
                .skip(1)
                .all(|v| is_segment(v, Segment::Base))
            {
                return Err(ParseError::PathSegment);
            }

            Ok(Self::Absolute(path.to_string()))
        } else {
            let mut segments = path.split('/');
            let first = segments.next().unwrap_or_default();

            if !is_segment(first, Segment::NzNc) || !segments.all(|v| is_segment(v, Segment::Base))
            {
                return Err(ParseError::PathSegment);
            }

            Ok(Self::NoScheme(path.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fragment_before_query() {
        let url = RelativeDidUrl::from_str("foo#bar?baz").expect("valid");

        assert_eq!(url.path, RelativeDidUrlPath::NoScheme("foo".to_string()));
        assert_eq!(url.query, None);
        assert_eq!(url.fragment.as_deref(), Some("bar?baz"));
        assert_eq!(url.to_string(), "foo#bar?baz");
    }

    #[test]
    fn test_round_trip() {
        for s in [
            "",
            "#key1",
            "/a/b?q=1#f",
            "foo/bar",
            "foo/bar:baz",
            "?q=1",
            "/abs",
        ] {
            let url = RelativeDidUrl::from_str(s).expect("valid");
            assert_eq!(url.to_string(), s);
        }
    }

    #[test]
    fn test_rejects_control_characters() {
        for s in [
            "#frag with space",
            "?a=b\r\nX-Evil: 1",
            "/path%4",
            "#\u{430}",
        ] {
            assert!(
                RelativeDidUrl::from_str(s).is_err(),
                "{s:?} should be rejected"
            );
        }
    }

    #[test]
    fn test_rejects_double_slash() {
        assert!(RelativeDidUrl::from_str("//evil.com/path").is_err());
    }
}
