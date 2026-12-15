//! Parser and NFA builder of the POSIX regex engine (see `regex.rs`).
//!
//! This is a structural re-implementation of the glibc 2.39 front end
//! (`posix/regcomp.c`): the same token rules (`peek_token`), the same parse tree
//! (`parse_reg_exp` / `parse_branch` / `parse_expression` / `parse_dup_op` ...), the same
//! tree rewrites (`{m,n}` expansion with duplicated sub-trees, `optimize_subexps`,
//! `lower_subexps`) and the same post-order node numbering, because the order of the epsilon
//! destinations of a node (sorted by node index) decides which sub-match glibc reports.
//!
//! Locale: the C locale (single byte characters, ASCII ctype, collation order = byte value).

use super::{
    REG_BADBR, REG_BADPAT, REG_BADRPT, REG_EBRACE, REG_EBRACK, REG_ECOLLATE, REG_ECTYPE,
    REG_EESCAPE, REG_EPAREN, REG_ERANGE, REG_ERPAREN, REG_ESIZE, REG_ESPACE, REG_ESUBREG,
};

pub(crate) const RE_DUP_MAX: i64 = 0x7fff;
/// DEVIATION: glibc only stops at memory exhaustion; we stop at this many tree nodes.
const MAX_TREE_NODES: usize = 4_000_000;
/// DEVIATION: glibc recurses until the C stack is exhausted; we stop at this nesting depth.
const MAX_NEST: usize = 1500;
const NIL: usize = usize::MAX;

pub(crate) const PREV_WORD_CONSTRAINT: u32 = 0x0001;
pub(crate) const PREV_NOTWORD_CONSTRAINT: u32 = 0x0002;
pub(crate) const NEXT_WORD_CONSTRAINT: u32 = 0x0004;
pub(crate) const NEXT_NOTWORD_CONSTRAINT: u32 = 0x0008;
pub(crate) const PREV_NEWLINE_CONSTRAINT: u32 = 0x0010;
pub(crate) const NEXT_NEWLINE_CONSTRAINT: u32 = 0x0020;
pub(crate) const PREV_BEGBUF_CONSTRAINT: u32 = 0x0040;
pub(crate) const NEXT_ENDBUF_CONSTRAINT: u32 = 0x0080;
const WORD_DELIM_CONSTRAINT: u32 = 0x0100;
const NOT_WORD_DELIM_CONSTRAINT: u32 = 0x0200;

const INSIDE_WORD: u32 = PREV_WORD_CONSTRAINT | NEXT_WORD_CONSTRAINT;
const WORD_FIRST: u32 = PREV_NOTWORD_CONSTRAINT | NEXT_WORD_CONSTRAINT;
const WORD_LAST: u32 = PREV_WORD_CONSTRAINT | NEXT_NOTWORD_CONSTRAINT;
const INSIDE_NOTWORD: u32 = PREV_NOTWORD_CONSTRAINT | NEXT_NOTWORD_CONSTRAINT;
const LINE_FIRST: u32 = PREV_NEWLINE_CONSTRAINT;
const LINE_LAST: u32 = NEXT_NEWLINE_CONSTRAINT;
const BUF_FIRST: u32 = PREV_BEGBUF_CONSTRAINT;
const BUF_LAST: u32 = NEXT_ENDBUF_CONSTRAINT;

type Set256 = [bool; 256];

/// Kind of an NFA node (glibc `re_token_type_t` after lowering).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Char(u8),
    Period,
    Set(usize),
    BackRef(usize),
    Open(usize),
    Close(usize),
    Anchor(u32),
    Alt,
    Star,
    End,
}

impl Kind {
    /// glibc `IS_EPSILON_NODE`.
    pub(crate) fn is_epsilon(self) -> bool {
        matches!(
            self,
            Kind::Open(_) | Kind::Close(_) | Kind::Anchor(_) | Kind::Alt | Kind::Star
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NNode {
    pub kind: Kind,
    /// `opt_subexp` (only meaningful on Open/Close).
    pub opt: bool,
    /// glibc `token.duplicated` (node of a tree copy made for `{m,n}` / `+`).
    pub dup: bool,
    /// `dfa->nexts[]` (non-epsilon nodes and back references).
    pub next: usize,
    /// `dfa->edests[]`, sorted by node index; `ned` valid entries.
    pub ed: [usize; 2],
    pub ned: usize,
}

/// The compiled automaton.
pub(crate) struct Nfa {
    pub nodes: Vec<NNode>,
    pub sets: Vec<Set256>,
    pub init: usize,
    pub nsub: usize,
    pub nbackref: usize,
    /// `dfa->subexp_map` (identity entries when unused).
    pub subexp_map: Option<Vec<usize>>,
    /// Groups referenced by a back reference (after remapping).
    pub bkref_groups: Vec<usize>,
}

// ---------------------------------------------------------------------------------------------
// Tokens

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TT {
    Character,
    EndOfRe,
    BackSlash,
    OpAlt,
    OpBackRef,
    OpOpenSubexp,
    OpCloseSubexp,
    OpDupAsterisk,
    OpDupPlus,
    OpDupQuestion,
    OpOpenDupNum,
    OpCloseDupNum,
    OpOpenBracket,
    OpPeriod,
    Anchor,
    OpWord,
    OpNotWord,
    OpSpace,
    OpNotSpace,
    // bracket expression tokens
    OpOpenCollElem,
    OpOpenEquivClass,
    OpOpenCharClass,
    OpCharsetRange,
    OpCloseBracket,
    OpNonMatchList,
}

#[derive(Clone, Copy, Debug)]
struct Token {
    ty: TT,
    c: u8,
    idx: usize,
    ctx: u32,
}

impl Token {
    fn new() -> Token {
        Token {
            ty: TT::EndOfRe,
            c: 0,
            idx: 0,
            ctx: 0,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Parse tree

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NT {
    Char,
    End,
    Set,
    BackRef,
    Period,
    OpenSub,
    CloseSub,
    Alt,
    Star,
    Anchor,
    Concat,
    SubExp,
}

#[derive(Clone, Copy, Debug)]
struct TNode {
    ty: NT,
    c: u8,
    /// sub-expression index, back reference index (0 based) or set index.
    idx: usize,
    ctx: u32,
    opt: bool,
    /// glibc `token.duplicated`: node made by `duplicate_tree`.
    dup: bool,
    left: usize,
    right: usize,
    first: usize,
    next: usize,
    node_idx: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElemTy {
    SbChar,
    CollSym,
    EquivClass,
    CharClass,
}

struct Elem {
    ty: ElemTy,
    ch: u8,
    name: Vec<u8>,
}

impl Elem {
    fn new() -> Elem {
        Elem {
            ty: ElemTy::CollSym,
            ch: 0,
            name: Vec::new(),
        }
    }
}

struct Parser<'a> {
    orig: &'a [u8],
    /// The pattern as the matcher sees it (upper-cased with REG_ICASE).
    mbs: Vec<u8>,
    pos: usize,
    ere: bool,
    icase: bool,
    /// REG_NEWLINE: `.` and `[^...]` do not match newline.
    newline: bool,
    nodes: Vec<TNode>,
    sets: Vec<Set256>,
    nsub: usize,
    completed_bkref_map: u32,
    used_bkref_map: u32,
    nbackref: usize,
}

type Res<T> = Result<T, u32>;

/// The C-locale ctype predicates glibc's `build_charclass` loops over.
fn class_pred(name: &[u8], c: u8) -> Option<bool> {
    Some(match name {
        b"alnum" => c.is_ascii_alphanumeric(),
        b"cntrl" => c.is_ascii_control(),
        b"lower" => c.is_ascii_lowercase(),
        b"space" => matches!(c, b' ' | 9..=13),
        b"alpha" => c.is_ascii_alphabetic(),
        b"digit" => c.is_ascii_digit(),
        b"print" => (32..=126).contains(&c),
        b"upper" => c.is_ascii_uppercase(),
        b"blank" => c == b' ' || c == b'\t',
        b"graph" => (33..=126).contains(&c),
        b"punct" => c.is_ascii_punctuation(),
        b"xdigit" => c.is_ascii_hexdigit(),
        _ => return None,
    })
}

impl<'a> Parser<'a> {
    fn eoi(&self) -> bool {
        self.pos >= self.mbs.len()
    }

    // C: regcomp.c:peek_token
    fn peek_token(&self, pos: usize, caret_here: bool) -> (Token, usize) {
        let mut t = Token::new();
        if pos >= self.mbs.len() {
            t.ty = TT::EndOfRe;
            return (t, 0);
        }
        let c = self.mbs[pos];
        t.c = c;
        if c == b'\\' {
            if pos + 1 >= self.mbs.len() {
                t.ty = TT::BackSlash;
                return (t, 1);
            }
            let c2 = self.orig[pos + 1];
            t.c = c2;
            t.ty = TT::Character;
            match c2 {
                b'|' => {
                    if !self.ere {
                        t.ty = TT::OpAlt;
                    }
                }
                b'1'..=b'9' => {
                    t.ty = TT::OpBackRef;
                    t.idx = (c2 - b'1') as usize;
                }
                b'<' => {
                    t.ty = TT::Anchor;
                    t.ctx = WORD_FIRST;
                }
                b'>' => {
                    t.ty = TT::Anchor;
                    t.ctx = WORD_LAST;
                }
                b'b' => {
                    t.ty = TT::Anchor;
                    t.ctx = WORD_DELIM_CONSTRAINT;
                }
                b'B' => {
                    t.ty = TT::Anchor;
                    t.ctx = NOT_WORD_DELIM_CONSTRAINT;
                }
                b'w' => t.ty = TT::OpWord,
                b'W' => t.ty = TT::OpNotWord,
                b's' => t.ty = TT::OpSpace,
                b'S' => t.ty = TT::OpNotSpace,
                b'`' => {
                    t.ty = TT::Anchor;
                    t.ctx = BUF_FIRST;
                }
                b'\'' => {
                    t.ty = TT::Anchor;
                    t.ctx = BUF_LAST;
                }
                b'(' => {
                    if !self.ere {
                        t.ty = TT::OpOpenSubexp;
                    }
                }
                b')' => {
                    if !self.ere {
                        t.ty = TT::OpCloseSubexp;
                    }
                }
                b'+' => {
                    if !self.ere {
                        t.ty = TT::OpDupPlus;
                    }
                }
                b'?' => {
                    if !self.ere {
                        t.ty = TT::OpDupQuestion;
                    }
                }
                b'{' => {
                    if !self.ere {
                        t.ty = TT::OpOpenDupNum;
                    }
                }
                b'}' => {
                    if !self.ere {
                        t.ty = TT::OpCloseDupNum;
                    }
                }
                _ => {}
            }
            return (t, 2);
        }
        t.ty = TT::Character;
        match c {
            b'|' => {
                if self.ere {
                    t.ty = TT::OpAlt;
                }
            }
            b'*' => t.ty = TT::OpDupAsterisk,
            b'+' => {
                if self.ere {
                    t.ty = TT::OpDupPlus;
                }
            }
            b'?' => {
                if self.ere {
                    t.ty = TT::OpDupQuestion;
                }
            }
            b'{' => {
                if self.ere {
                    t.ty = TT::OpOpenDupNum;
                }
            }
            b'}' => {
                if self.ere {
                    t.ty = TT::OpCloseDupNum;
                }
            }
            b'(' => {
                if self.ere {
                    t.ty = TT::OpOpenSubexp;
                }
            }
            b')' => {
                if self.ere {
                    t.ty = TT::OpCloseSubexp;
                }
            }
            b'[' => t.ty = TT::OpOpenBracket,
            b'.' => t.ty = TT::OpPeriod,
            b'^' => {
                // RE_CONTEXT_INDEP_ANCHORS is the ERE flag; RE_NEWLINE_ALT is never set.
                if !(self.ere || caret_here) && pos != 0 {
                    return (t, 1);
                }
                t.ty = TT::Anchor;
                t.ctx = LINE_FIRST;
            }
            b'$' => {
                if !self.ere && pos + 1 != self.mbs.len() {
                    let (next, _) = self.peek_token(pos + 1, caret_here);
                    if next.ty != TT::OpAlt && next.ty != TT::OpCloseSubexp {
                        return (t, 1);
                    }
                }
                t.ty = TT::Anchor;
                t.ctx = LINE_LAST;
            }
            _ => {}
        }
        (t, 1)
    }

    fn fetch_token(&mut self, caret_here: bool) -> Token {
        let (t, len) = self.peek_token(self.pos, caret_here);
        self.pos += len;
        t
    }

    // C: regcomp.c:peek_token_bracket
    fn peek_token_bracket(&self) -> (Token, usize) {
        let mut t = Token::new();
        if self.eoi() {
            t.ty = TT::EndOfRe;
            return (t, 0);
        }
        let c = self.mbs[self.pos];
        t.c = c;
        if c == b'[' {
            let c2 = if self.pos + 1 < self.mbs.len() {
                self.mbs[self.pos + 1]
            } else {
                0
            };
            t.c = c2;
            let mut len = 2;
            match c2 {
                b'.' => t.ty = TT::OpOpenCollElem,
                b'=' => t.ty = TT::OpOpenEquivClass,
                b':' => t.ty = TT::OpOpenCharClass,
                _ => {
                    t.ty = TT::Character;
                    t.c = c;
                    len = 1;
                }
            }
            return (t, len);
        }
        t.ty = match c {
            b'-' => TT::OpCharsetRange,
            b']' => TT::OpCloseBracket,
            b'^' => TT::OpNonMatchList,
            _ => TT::Character,
        };
        (t, 1)
    }

    // -----------------------------------------------------------------------------------------
    // tree construction

    fn new_node(&mut self, ty: NT, left: usize, right: usize) -> Res<usize> {
        if self.nodes.len() >= MAX_TREE_NODES {
            return Err(REG_ESPACE);
        }
        self.nodes.push(TNode {
            ty,
            c: 0,
            idx: 0,
            ctx: 0,
            opt: false,
            dup: false,
            left,
            right,
            first: NIL,
            next: NIL,
            node_idx: NIL,
        });
        Ok(self.nodes.len() - 1)
    }

    fn create_tree(&mut self, left: Option<usize>, right: Option<usize>, ty: NT) -> Res<usize> {
        self.new_node(ty, left.unwrap_or(NIL), right.unwrap_or(NIL))
    }

    /// `create_token_tree` for a leaf token.
    fn token_tree(&mut self, t: &Token) -> Res<usize> {
        let ty = match t.ty {
            TT::Character => NT::Char,
            TT::OpPeriod => NT::Period,
            TT::Anchor => NT::Anchor,
            TT::OpBackRef => NT::BackRef,
            _ => NT::Char,
        };
        let n = self.new_node(ty, NIL, NIL)?;
        self.nodes[n].c = t.c;
        self.nodes[n].idx = t.idx;
        self.nodes[n].ctx = t.ctx;
        Ok(n)
    }

    fn set_tree(&mut self, set: Set256) -> Res<usize> {
        let n = self.new_node(NT::Set, NIL, NIL)?;
        self.sets.push(set);
        self.nodes[n].idx = self.sets.len() - 1;
        Ok(n)
    }

    fn postorder_list(&self, root: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack: Vec<(usize, bool)> = vec![(root, false)];
        while let Some((n, done)) = stack.pop() {
            if done {
                out.push(n);
                continue;
            }
            stack.push((n, true));
            let node = &self.nodes[n];
            if node.right != NIL {
                stack.push((node.right, false));
            }
            if node.left != NIL {
                stack.push((node.left, false));
            }
        }
        out
    }

    fn preorder_list(&self, root: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            out.push(n);
            let node = &self.nodes[n];
            if node.right != NIL {
                stack.push(node.right);
            }
            if node.left != NIL {
                stack.push(node.left);
            }
        }
        out
    }

    // C: regcomp.c:duplicate_tree
    fn duplicate_tree(&mut self, root: usize) -> Res<usize> {
        let mut map: Vec<(usize, usize)> = Vec::new();
        let order = self.preorder_list(root);
        // copy in preorder, then wire children through the map (original index -> clone index)
        for &n in &order {
            let mut cp = self.nodes[n];
            cp.opt = false; // create_token_tree clears opt_subexp
            cp.dup = true;
            cp.first = NIL;
            cp.next = NIL;
            cp.node_idx = NIL;
            if self.nodes.len() >= MAX_TREE_NODES {
                return Err(REG_ESPACE);
            }
            self.nodes.push(cp);
            map.push((n, self.nodes.len() - 1));
        }
        // `order` is the preorder of the subtree; build a lookup for children.
        let mut lookup = std::collections::HashMap::with_capacity(map.len());
        for &(o, c) in &map {
            lookup.insert(o, c);
        }
        for &(o, c) in &map {
            let (l, r) = (self.nodes[o].left, self.nodes[o].right);
            self.nodes[c].left = if l == NIL { NIL } else { lookup[&l] };
            self.nodes[c].right = if r == NIL { NIL } else { lookup[&r] };
        }
        Ok(map[0].1)
    }

    fn mark_opt_subexp(&mut self, root: usize, idx: usize) {
        for n in self.postorder_list(root) {
            if self.nodes[n].ty == NT::SubExp && self.nodes[n].idx == idx {
                self.nodes[n].opt = true;
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // parser

    // C: regcomp.c:parse
    fn parse(&mut self) -> Res<usize> {
        let mut tok = self.fetch_token(true);
        let tree = self.parse_reg_exp(&mut tok, 0)?;
        let eor = self.create_tree(None, None, NT::End)?;
        match tree {
            Some(t) => self.create_tree(Some(t), Some(eor), NT::Concat),
            None => Ok(eor),
        }
    }

    // C: regcomp.c:parse_reg_exp
    fn parse_reg_exp(&mut self, tok: &mut Token, nest: usize) -> Res<Option<usize>> {
        let initial_bkref_map = self.completed_bkref_map;
        let mut tree = self.parse_branch(tok, nest)?;
        while tok.ty == TT::OpAlt {
            *tok = self.fetch_token(true);
            let branch;
            if tok.ty != TT::OpAlt
                && tok.ty != TT::EndOfRe
                && (nest == 0 || tok.ty != TT::OpCloseSubexp)
            {
                let accumulated = self.completed_bkref_map;
                self.completed_bkref_map = initial_bkref_map;
                branch = self.parse_branch(tok, nest)?;
                self.completed_bkref_map |= accumulated;
            } else {
                branch = None;
            }
            tree = Some(self.create_tree(tree, branch, NT::Alt)?);
        }
        Ok(tree)
    }

    // C: regcomp.c:parse_branch
    fn parse_branch(&mut self, tok: &mut Token, nest: usize) -> Res<Option<usize>> {
        let mut tree = self.parse_expression(tok, nest)?;
        while tok.ty != TT::OpAlt
            && tok.ty != TT::EndOfRe
            && (nest == 0 || tok.ty != TT::OpCloseSubexp)
        {
            let expr = self.parse_expression(tok, nest)?;
            match (tree, expr) {
                (Some(t), Some(e)) => {
                    tree = Some(self.create_tree(Some(t), Some(e), NT::Concat)?)
                }
                (None, e) => tree = e,
                _ => {}
            }
        }
        Ok(tree)
    }

    // C: regcomp.c:parse_expression
    fn parse_expression(&mut self, tok: &mut Token, nest: usize) -> Res<Option<usize>> {
        if nest > MAX_NEST {
            return Err(REG_ESPACE);
        }
        let tree: usize;
        match tok.ty {
            TT::Character => {
                tree = self.token_tree(tok)?;
            }
            TT::OpOpenSubexp => {
                match self.parse_sub_exp(tok, nest + 1)? {
                    Some(t) => tree = t,
                    None => return Ok(None),
                };
            }
            TT::OpOpenBracket => {
                tree = self.parse_bracket_exp(tok)?;
            }
            TT::OpBackRef => {
                if self.completed_bkref_map & (1u32 << tok.idx) == 0 {
                    return Err(REG_ESUBREG);
                }
                self.used_bkref_map |= 1u32 << tok.idx;
                tree = self.token_tree(tok)?;
                self.nbackref += 1;
            }
            TT::OpOpenDupNum
            | TT::OpDupAsterisk
            | TT::OpDupPlus
            | TT::OpDupQuestion
            | TT::OpCloseSubexp
            | TT::OpCloseDupNum => {
                if tok.ty == TT::OpOpenDupNum && !self.ere {
                    // RE_CONTEXT_INVALID_DUP
                    return Err(REG_BADRPT);
                }
                if matches!(
                    tok.ty,
                    TT::OpOpenDupNum | TT::OpDupAsterisk | TT::OpDupPlus | TT::OpDupQuestion
                ) && self.ere
                {
                    // RE_CONTEXT_INVALID_OPS
                    return Err(REG_BADRPT);
                }
                if tok.ty == TT::OpCloseSubexp && !self.ere {
                    // no RE_UNMATCHED_RIGHT_PAREN_ORD
                    return Err(REG_ERPAREN);
                }
                tok.ty = TT::Character;
                tree = self.token_tree(tok)?;
            }
            TT::Anchor => {
                let t;
                if tok.ctx == WORD_DELIM_CONSTRAINT || tok.ctx == NOT_WORD_DELIM_CONSTRAINT {
                    let (c1, c2) = if tok.ctx == WORD_DELIM_CONSTRAINT {
                        (WORD_FIRST, WORD_LAST)
                    } else {
                        (INSIDE_WORD, INSIDE_NOTWORD)
                    };
                    let mut tk = *tok;
                    tk.ctx = c1;
                    let first = self.token_tree(&tk)?;
                    tk.ctx = c2;
                    let last = self.token_tree(&tk)?;
                    t = self.create_tree(Some(first), Some(last), NT::Alt)?;
                } else {
                    t = self.token_tree(tok)?;
                }
                // ANCHORs can't be followed by repetition operators.
                *tok = self.fetch_token(false);
                return Ok(Some(t));
            }
            TT::OpPeriod => {
                tree = self.token_tree(tok)?;
            }
            TT::OpWord | TT::OpNotWord => {
                tree = self.build_charclass_op(b"alnum", b"_", tok.ty == TT::OpNotWord)?;
            }
            TT::OpSpace | TT::OpNotSpace => {
                tree = self.build_charclass_op(b"space", b"", tok.ty == TT::OpNotSpace)?;
            }
            TT::OpAlt | TT::EndOfRe => return Ok(None),
            TT::BackSlash => return Err(REG_EESCAPE),
            _ => return Ok(None),
        }
        *tok = self.fetch_token(false);
        let mut tree = Some(tree);
        while matches!(
            tok.ty,
            TT::OpDupAsterisk | TT::OpDupPlus | TT::OpDupQuestion | TT::OpOpenDupNum
        ) {
            let dup = self.parse_dup_op(tree, tok)?;
            tree = dup;
            // In BRE consecutive duplications are not allowed.
            if !self.ere && matches!(tok.ty, TT::OpDupAsterisk | TT::OpOpenDupNum) {
                return Err(REG_BADRPT);
            }
        }
        Ok(tree)
    }

    // C: regcomp.c:parse_sub_exp
    fn parse_sub_exp(&mut self, tok: &mut Token, nest: usize) -> Res<Option<usize>> {
        let cur_nsub = self.nsub;
        self.nsub += 1;
        *tok = self.fetch_token(true);
        let tree = if tok.ty == TT::OpCloseSubexp {
            None
        } else {
            let t = self.parse_reg_exp(tok, nest)?;
            if tok.ty != TT::OpCloseSubexp {
                return Err(REG_EPAREN);
            }
            t
        };
        if cur_nsub <= 8 {
            self.completed_bkref_map |= 1u32 << cur_nsub;
        }
        let n = self.create_tree(tree, None, NT::SubExp)?;
        self.nodes[n].idx = cur_nsub;
        Ok(Some(n))
    }

    // C: regcomp.c:fetch_number
    fn fetch_number(&mut self, tok: &mut Token) -> i64 {
        let mut num: i64 = -1;
        loop {
            *tok = self.fetch_token(false);
            let c = tok.c;
            if tok.ty == TT::EndOfRe {
                return -2;
            }
            if tok.ty == TT::OpCloseDupNum || c == b',' {
                break;
            }
            num = if tok.ty != TT::Character || !c.is_ascii_digit() || num == -2 {
                -2
            } else if num == -1 {
                (c - b'0') as i64
            } else {
                std::cmp::min(RE_DUP_MAX + 1, num * 10 + (c - b'0') as i64)
            };
        }
        num
    }

    // C: regcomp.c:parse_dup_op
    fn parse_dup_op(&mut self, elem: Option<usize>, tok: &mut Token) -> Res<Option<usize>> {
        let start: i64;
        let end: i64;
        if tok.ty == TT::OpOpenDupNum {
            let mut e = 0i64;
            let mut s = self.fetch_number(tok);
            if s == -1 {
                if tok.ty == TT::Character && tok.c == b',' {
                    s = 0; // "{,m}" is "{0,m}"
                } else {
                    return Err(REG_BADBR);
                }
            }
            if s != -2 {
                e = if tok.ty == TT::OpCloseDupNum {
                    s
                } else if tok.ty == TT::Character && tok.c == b',' {
                    self.fetch_number(tok)
                } else {
                    -2
                };
            }
            if s == -2 || e == -2 {
                return Err(if tok.ty == TT::EndOfRe {
                    REG_EBRACE
                } else {
                    REG_BADBR
                });
            }
            if (e != -1 && s > e) || tok.ty != TT::OpCloseDupNum {
                return Err(REG_BADBR);
            }
            if RE_DUP_MAX < (if e == -1 { s } else { e }) {
                return Err(REG_ESIZE);
            }
            start = s;
            end = e;
        } else {
            start = if tok.ty == TT::OpDupPlus { 1 } else { 0 };
            end = if tok.ty == TT::OpDupQuestion { 1 } else { -1 };
        }

        *tok = self.fetch_token(false);

        let mut elem = match elem {
            None => return Ok(None),
            Some(e) => e,
        };
        if start == 0 && end == 0 {
            return Ok(None);
        }

        // Extract "<re>{n,m}" to "<re><re>...<re><re>{0,<m-n>}".
        let old_tree: Option<usize>;
        if start > 0 {
            let mut tree = elem;
            for _ in 2..=start {
                elem = self.duplicate_tree(elem)?;
                tree = self.create_tree(Some(tree), Some(elem), NT::Concat)?;
            }
            if start == end {
                return Ok(Some(tree));
            }
            // Duplicate ELEM before it is marked optional.
            elem = self.duplicate_tree(elem)?;
            old_tree = Some(tree);
        } else {
            old_tree = None;
        }

        if self.nodes[elem].ty == NT::SubExp {
            let subidx = self.nodes[elem].idx;
            self.mark_opt_subexp(elem, subidx);
        }

        let mut tree =
            self.create_tree(Some(elem), None, if end == -1 { NT::Star } else { NT::Alt })?;

        // <re>{0,n} is rewritten as (<re>(<re>...<re>?)?)?
        if end != -1 {
            let mut i = start + 2;
            while i <= end {
                elem = self.duplicate_tree(elem)?;
                tree = self.create_tree(Some(tree), Some(elem), NT::Concat)?;
                tree = self.create_tree(Some(tree), None, NT::Alt)?;
                i += 1;
            }
        }

        if let Some(o) = old_tree {
            tree = self.create_tree(Some(o), Some(tree), NT::Concat)?;
        }
        Ok(Some(tree))
    }

    // -----------------------------------------------------------------------------------------
    // bracket expressions

    // C: regcomp.c:parse_bracket_exp
    fn parse_bracket_exp(&mut self, tok: &mut Token) -> Res<usize> {
        let mut sb: Set256 = [false; 256];
        let mut non_match = false;
        let (t, mut token_len) = self.peek_token_bracket();
        *tok = t;
        if tok.ty == TT::EndOfRe {
            return Err(REG_BADPAT);
        }
        if tok.ty == TT::OpNonMatchList {
            non_match = true;
            if self.newline {
                // RE_HAT_LISTS_NOT_NEWLINE
                sb[b'\n' as usize] = true;
            }
            self.pos += token_len;
            let (t, l) = self.peek_token_bracket();
            *tok = t;
            token_len = l;
            if tok.ty == TT::EndOfRe {
                return Err(REG_BADPAT);
            }
        }
        // We treat the first ']' as a normal character.
        if tok.ty == TT::OpCloseBracket {
            tok.ty = TT::Character;
        }
        let mut first_round = true;
        loop {
            let mut start_elem = Elem::new();
            self.parse_bracket_element(&mut start_elem, tok, token_len, first_round)?;
            first_round = false;

            let (t, l) = self.peek_token_bracket();
            *tok = t;
            token_len = l;

            let mut token_len2 = 0;
            let mut token2 = Token::new();
            let mut is_range_exp = false;
            if start_elem.ty != ElemTy::CharClass && start_elem.ty != ElemTy::EquivClass {
                if tok.ty == TT::EndOfRe {
                    return Err(REG_EBRACK);
                }
                if tok.ty == TT::OpCharsetRange {
                    self.pos += token_len; // skip '-'
                    let (t2, l2) = self.peek_token_bracket();
                    token2 = t2;
                    token_len2 = l2;
                    if token2.ty == TT::EndOfRe {
                        return Err(REG_EBRACK);
                    }
                    if token2.ty == TT::OpCloseBracket {
                        // We treat the last '-' as a normal character.
                        self.pos -= token_len;
                        tok.ty = TT::Character;
                    } else {
                        is_range_exp = true;
                    }
                }
            }

            if is_range_exp {
                let mut end_elem = Elem::new();
                self.parse_bracket_element(&mut end_elem, &token2, token_len2, true)?;
                let (t, l) = self.peek_token_bracket();
                *tok = t;
                token_len = l;
                self.build_range_exp(&mut sb, &start_elem, &end_elem)?;
            } else {
                match start_elem.ty {
                    ElemTy::SbChar => sb[start_elem.ch as usize] = true,
                    ElemTy::EquivClass => {
                        // build_equiv_class, nrules == 0
                        if start_elem.name.len() != 1 {
                            return Err(REG_ECOLLATE);
                        }
                        sb[start_elem.name[0] as usize] = true;
                    }
                    ElemTy::CollSym => {
                        // build_collating_symbol, nrules == 0
                        if start_elem.name.len() != 1 {
                            return Err(REG_ECOLLATE);
                        }
                        sb[start_elem.name[0] as usize] = true;
                    }
                    ElemTy::CharClass => {
                        self.build_charclass(&mut sb, &start_elem.name, self.icase)?;
                    }
                }
            }
            if tok.ty == TT::EndOfRe {
                return Err(REG_EBRACK);
            }
            if tok.ty == TT::OpCloseBracket {
                break;
            }
        }
        self.pos += token_len; // skip the ']'
        if non_match {
            for b in sb.iter_mut() {
                *b = !*b;
            }
        }
        self.set_tree(sb)
    }

    // C: regcomp.c:parse_bracket_element
    fn parse_bracket_element(
        &mut self,
        elem: &mut Elem,
        tok: &Token,
        token_len: usize,
        accept_hyphen: bool,
    ) -> Res<()> {
        self.pos += token_len;
        if matches!(
            tok.ty,
            TT::OpOpenCollElem | TT::OpOpenCharClass | TT::OpOpenEquivClass
        ) {
            return self.parse_bracket_symbol(elem, tok);
        }
        if tok.ty == TT::OpCharsetRange && !accept_hyphen {
            // A '-' must only appear as anything but a range indicator before the closing bracket.
            let (token2, _) = self.peek_token_bracket();
            if token2.ty != TT::OpCloseBracket {
                return Err(REG_ERANGE);
            }
        }
        elem.ty = ElemTy::SbChar;
        elem.ch = tok.c;
        Ok(())
    }

    // C: regcomp.c:parse_bracket_symbol
    fn parse_bracket_symbol(&mut self, elem: &mut Elem, tok: &Token) -> Res<()> {
        let delim = tok.c;
        if self.eoi() {
            return Err(REG_EBRACK);
        }
        let mut name = Vec::new();
        let mut i = 0;
        loop {
            if i >= 32 {
                return Err(REG_EBRACK);
            }
            let ch = if tok.ty == TT::OpOpenCharClass {
                self.orig[self.pos]
            } else {
                self.mbs[self.pos]
            };
            self.pos += 1;
            if self.eoi() {
                return Err(REG_EBRACK);
            }
            if ch == delim && self.mbs[self.pos] == b']' {
                break;
            }
            name.push(ch);
            i += 1;
        }
        self.pos += 1;
        // The C name buffer is NUL terminated: an embedded NUL ends the name.
        if let Some(z) = name.iter().position(|&b| b == 0) {
            name.truncate(z);
        }
        elem.name = name;
        elem.ty = match tok.ty {
            TT::OpOpenCollElem => ElemTy::CollSym,
            TT::OpOpenEquivClass => ElemTy::EquivClass,
            _ => ElemTy::CharClass,
        };
        Ok(())
    }

    // C: regcomp.c:build_range_exp (_LIBC variant, nrules == 0, single byte)
    fn build_range_exp(&self, sb: &mut Set256, start: &Elem, end: &Elem) -> Res<()> {
        if matches!(start.ty, ElemTy::EquivClass | ElemTy::CharClass)
            || matches!(end.ty, ElemTy::EquivClass | ElemTy::CharClass)
        {
            return Err(REG_ERANGE);
        }
        let val = |e: &Elem| -> Option<u32> {
            match e.ty {
                ElemTy::SbChar => Some(e.ch as u32),
                ElemTy::CollSym => {
                    if e.name.len() == 1 {
                        Some(e.name[0] as u32)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        let (s, e) = match (val(start), val(end)) {
            (Some(s), Some(e)) => (s, e),
            _ => return Err(REG_ECOLLATE),
        };
        if s > e {
            return Err(REG_ERANGE);
        }
        for ch in s..=e {
            sb[ch as usize] = true;
        }
        Ok(())
    }

    // C: regcomp.c:build_charclass
    fn build_charclass(&self, sb: &mut Set256, class_name: &[u8], icase: bool) -> Res<()> {
        let mut name = class_name;
        if icase && (name == b"upper" || name == b"lower") {
            name = b"alpha";
        }
        if class_pred(name, 0).is_none() {
            return Err(REG_ECTYPE);
        }
        for i in 0..256usize {
            if class_pred(name, i as u8) == Some(true) {
                sb[i] = true;
            }
        }
        Ok(())
    }

    // C: regcomp.c:build_charclass_op
    fn build_charclass_op(
        &mut self,
        class_name: &[u8],
        extra: &[u8],
        non_match: bool,
    ) -> Res<usize> {
        let mut sb: Set256 = [false; 256];
        self.build_charclass(&mut sb, class_name, false)?;
        for &e in extra {
            sb[e as usize] = true;
        }
        if non_match {
            for b in sb.iter_mut() {
                *b = !*b;
            }
        }
        self.set_tree(sb)
    }
}

// ---------------------------------------------------------------------------------------------
// analysis: tree -> NFA

/// Compile `pattern` (already truncated at the first NUL).
pub(crate) fn compile(pattern: &[u8], ere: bool, icase: bool, newline: bool) -> Result<Nfa, u32> {
    let mbs: Vec<u8> = if icase {
        pattern.iter().map(|b| b.to_ascii_uppercase()).collect()
    } else {
        pattern.to_vec()
    };
    let mut p = Parser {
        orig: pattern,
        mbs,
        pos: 0,
        ere,
        icase,
        newline,
        nodes: Vec::new(),
        sets: Vec::new(),
        nsub: 0,
        completed_bkref_map: 0,
        used_bkref_map: 0,
        nbackref: 0,
    };
    let root = p.parse()?;
    analyze(p, root)
}

// C: regcomp.c:analyze
fn analyze(mut p: Parser<'_>, root: usize) -> Result<Nfa, u32> {
    let nsub = p.nsub;

    // optimize_subexps (preorder, may rewrite node.left while descending)
    let mut subexp_map: Vec<usize> = (0..nsub).collect();
    {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if p.nodes[n].ty == NT::BackRef {
                let idx = p.nodes[n].idx;
                let m = subexp_map[idx];
                p.nodes[n].idx = m;
                p.used_bkref_map |= 1u32 << m;
            } else if p.nodes[n].ty == NT::SubExp {
                let l = p.nodes[n].left;
                if l != NIL && p.nodes[l].ty == NT::SubExp {
                    let other_idx = p.nodes[l].idx;
                    p.nodes[n].left = p.nodes[l].left;
                    let me = p.nodes[n].idx;
                    subexp_map[other_idx] = subexp_map[me];
                    if other_idx < 32 {
                        p.used_bkref_map &= !(1u32 << other_idx);
                    }
                }
            }
            let (l, r) = (p.nodes[n].left, p.nodes[n].right);
            if r != NIL {
                stack.push(r);
            }
            if l != NIL {
                stack.push(l);
            }
        }
    }
    let identity = subexp_map.iter().enumerate().all(|(i, &m)| i == m);

    // lower_subexps (postorder)
    for n in p.postorder_list(root) {
        for side in 0..2 {
            let child = if side == 0 {
                p.nodes[n].left
            } else {
                p.nodes[n].right
            };
            if child != NIL && p.nodes[child].ty == NT::SubExp {
                let lowered = lower_subexp(&mut p, child)?;
                if side == 0 {
                    p.nodes[n].left = lowered;
                } else {
                    p.nodes[n].right = lowered;
                }
            }
        }
    }

    // calc_first (postorder): number the NFA nodes
    let mut nn: Vec<NNode> = Vec::new();
    for n in p.postorder_list(root) {
        let t = p.nodes[n];
        if t.ty == NT::Concat {
            p.nodes[n].first = p.nodes[t.left].first;
            p.nodes[n].node_idx = p.nodes[t.left].node_idx;
        } else {
            let kind = match t.ty {
                NT::Char => Kind::Char(t.c),
                NT::End => Kind::End,
                NT::Set => Kind::Set(t.idx),
                NT::BackRef => Kind::BackRef(t.idx),
                NT::Period => Kind::Period,
                NT::OpenSub => Kind::Open(t.idx),
                NT::CloseSub => Kind::Close(t.idx),
                NT::Alt => Kind::Alt,
                NT::Star => Kind::Star,
                NT::Anchor => Kind::Anchor(t.ctx),
                NT::Concat | NT::SubExp => unreachable!("lowered before numbering"),
            };
            nn.push(NNode {
                kind,
                opt: t.opt,
                dup: t.dup,
                next: NIL,
                ed: [NIL; 2],
                ned: 0,
            });
            p.nodes[n].first = n;
            p.nodes[n].node_idx = nn.len() - 1;
        }
    }

    // calc_next (preorder)
    for n in p.preorder_list(root) {
        let t = p.nodes[n];
        match t.ty {
            NT::Star => {
                p.nodes[t.left].next = n;
            }
            NT::Concat => {
                p.nodes[t.left].next = p.nodes[t.right].first;
                p.nodes[t.right].next = t.next;
            }
            _ => {
                if t.left != NIL {
                    p.nodes[t.left].next = t.next;
                }
                if t.right != NIL {
                    p.nodes[t.right].next = t.next;
                }
            }
        }
    }

    // link_nfa_nodes
    for n in p.preorder_list(root) {
        let t = p.nodes[n];
        let idx = t.node_idx;
        let next_idx = |p: &Parser<'_>| p.nodes[t.next].node_idx;
        match t.ty {
            NT::Concat | NT::End => {}
            NT::Star | NT::Alt => {
                let left = if t.left != NIL {
                    p.nodes[p.nodes[t.left].first].node_idx
                } else {
                    next_idx(&p)
                };
                let right = if t.right != NIL {
                    p.nodes[p.nodes[t.right].first].node_idx
                } else {
                    next_idx(&p)
                };
                // re_node_set_init_2: sorted, duplicates collapsed
                let node = &mut nn[idx];
                if left == right {
                    node.ed = [left, NIL];
                    node.ned = 1;
                } else if left < right {
                    node.ed = [left, right];
                    node.ned = 2;
                } else {
                    node.ed = [right, left];
                    node.ned = 2;
                }
            }
            NT::Anchor | NT::OpenSub | NT::CloseSub => {
                let nx = next_idx(&p);
                let node = &mut nn[idx];
                node.ed = [nx, NIL];
                node.ned = 1;
            }
            NT::BackRef => {
                let nx = next_idx(&p);
                let node = &mut nn[idx];
                node.next = nx;
                node.ed = [nx, NIL];
                node.ned = 1;
            }
            _ => {
                let nx = next_idx(&p);
                nn[idx].next = nx;
            }
        }
    }

    let init = p.nodes[p.nodes[root].first].node_idx;
    let mut bkref_groups: Vec<usize> = nn
        .iter()
        .filter_map(|n| {
            if let Kind::BackRef(k) = n.kind {
                Some(k)
            } else {
                None
            }
        })
        .collect();
    bkref_groups.sort_unstable();
    bkref_groups.dedup();
    Ok(Nfa {
        nodes: nn,
        sets: p.sets,
        init,
        nsub,
        nbackref: p.nbackref,
        subexp_map: if identity { None } else { Some(subexp_map) },
        bkref_groups,
    })
}

// C: regcomp.c:lower_subexp
fn lower_subexp(p: &mut Parser<'_>, node: usize) -> Res<usize> {
    let body = p.nodes[node].left;
    let idx = p.nodes[node].idx;
    let opt = p.nodes[node].opt;
    let op = p.create_tree(None, None, NT::OpenSub)?;
    let cls = p.create_tree(None, None, NT::CloseSub)?;
    let tree1 = if body != NIL {
        p.create_tree(Some(body), Some(cls), NT::Concat)?
    } else {
        cls
    };
    let tree = p.create_tree(Some(op), Some(tree1), NT::Concat)?;
    p.nodes[op].idx = idx;
    p.nodes[cls].idx = idx;
    p.nodes[op].opt = opt;
    p.nodes[cls].opt = opt;
    Ok(tree)
}
