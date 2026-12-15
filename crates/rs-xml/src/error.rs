use std::fmt;

/// Why a document was rejected. The set mirrors the failure classes of expat's `XML_ERROR_*` (the libxml2 reader
/// reports only "failed"; the port maps its errors onto the closest class).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorKind {
    NoElements,
    InvalidToken,
    UnclosedToken,
    PartialChar,
    TagMismatch,
    DuplicateAttribute,
    JunkAfterDocElement,
    UndefinedEntity,
    RecursiveEntity,
    AsyncEntity,
    BadCharRef,
    BinaryEntityRef,
    ExternalEntityInAttribute,
    MisplacedXmlDecl,
    UnknownEncoding,
    IncorrectEncoding,
    UnclosedCdata,
    XmlDecl,
    Syntax,
    /// A DTD declaration is malformed.
    Dtd,
    /// Entity expansion exceeded the amplification limit (billion-laughs style abuse).
    Amplification,
    /// Nesting deeper than `Limits::max_depth`.
    TooDeep,
    /// Input, token, name or attribute-count limit exceeded.
    TooLarge,
    /// `feed` called after the end of input or after an error.
    Finished,
}

/// A fatal parse error and the byte offset (in the original input) it was detected at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error {
    pub kind: ErrorKind,
    pub offset: u64,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "XML parsing failed: {:?} at byte {}",
            self.kind, self.offset
        )
    }
}

impl std::error::Error for Error {}
