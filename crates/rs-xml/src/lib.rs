//! Pure-Rust XML reader and writer: everything libarchive's XAR reader and writer take from libxml2 / expat.
//!
//! * [`Parser`] is a push/pull XML 1.0 parser (UTF-8 input; `US-ASCII` and `ISO-8859-1` declarations are honoured)
//!   with two behaviour modes that reproduce what libarchive observes from its two XML back ends:
//!   [`Mode::Expat`] (the `HAVE_EXPAT_H` path: raw SAX-style events, character data in expat's own chunking,
//!   attribute defaults from the internal subset, qualified names) and [`Mode::Libxml2`] (the
//!   `HAVE_LIBXML_XMLREADER_H` path: reader node semantics, namespace-aware local names, coalesced text nodes,
//!   blank text reported as white space, CDATA and entity references reported separately, libxml2's size limits).
//! * [`Writer`] reproduces libxml2's `xmlTextWriter` byte for byte for the calls the XAR writer makes.
//!
//! Both modes enforce hard limits ([`Limits`]) on nesting depth, input size, token size and entity expansion, so
//! hostile input (deep nesting, huge attributes, billion-laughs entity abuse) is rejected cheaply.
#![forbid(unsafe_code)]

mod chars;
mod error;
mod parser;
mod tables;
mod writer;

pub use error::{Error, ErrorKind};
pub use parser::{parse_all, Limits, Mode, Parser, XmlDecl};
pub use writer::{Writer, WriterError};

/// One parse event.
///
/// * `Start.attrs` holds `(name, value)` pairs; `Start.empty` is true for `<a/>`. In [`Mode::Libxml2`] an empty
///   element produces no `End` event (as with `xmlTextReader`); in [`Mode::Expat`] it always does.
/// * `Text` is one `XML_CharacterDataHandler` call in expat mode (CDATA contents and expanded entities included)
///   and one whole non-blank `XML_READER_TYPE_TEXT` node in libxml2 mode.
/// * `Whitespace`, `CData` and `EntityRef` exist only in libxml2 mode (reader node types 13/14, 4 and 5); the XAR
///   reader ignores all three.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        empty: bool,
    },
    End {
        name: String,
    },
    Text(String),
    Whitespace(String),
    CData(String),
    EntityRef(String),
}
