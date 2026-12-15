//! Matcher of the POSIX regex engine (see `regex.rs`).
//!
//! Follows the structure of glibc 2.39 `posix/regexec.c`:
//! * the leftmost start position whose NFA run reaches END wins (`re_search_internal`),
//! * the overall match is the longest one from that start (`check_matching`, the DFA run),
//! * sub-matches come from `set_regs`: a walk over the nodes that lie on a complete path
//!   (`prune_impossible_nodes` / `sift_states_backward`), preferring the first epsilon
//!   destination (sorted by node index) that is still alive, with glibc's `eps_via_nodes`
//!   loop guard and `update_regs` register rules,
//! * patterns with back references use a memoised depth-first search over (node, position,
//!   referenced registers) instead of glibc's sub-match caches; first path in priority order
//!   that ends at the longest end.

use super::parse::{
    Kind, Nfa, NEXT_ENDBUF_CONSTRAINT, NEXT_NEWLINE_CONSTRAINT, NEXT_NOTWORD_CONSTRAINT,
    NEXT_WORD_CONSTRAINT, PREV_BEGBUF_CONSTRAINT, PREV_NEWLINE_CONSTRAINT, PREV_NOTWORD_CONSTRAINT,
    PREV_WORD_CONSTRAINT,
};
use super::{REG_NOTBOL, REG_NOTEOL};
use std::borrow::Cow;
use std::collections::HashSet;

const CONTEXT_WORD: u32 = 1;
const CONTEXT_NEWLINE: u32 = 2;
const CONTEXT_BEGBUF: u32 = 4;
const CONTEXT_ENDBUF: u32 = 8;
/// DEVIATION: glibc has no step limit; a back-reference search that needs more than this
/// many states is reported as "no match" instead of running (practically) forever.
const BT_BUDGET: usize = 20_000_000;

type Reg = (i64, i64);

/// A DFA state of glibc's `check_matching` (see `Matcher::build_state`): `e` holds the pairs
/// (node, constraint inherited from the anchors in front of it).
#[derive(PartialEq, Eq)]
struct DState {
    e: Vec<(usize, u32)>,
    ctx: u32,
    halt: bool,
    has_constraint: bool,
}

pub(crate) struct Flags {
    pub icase: bool,
    pub newline: bool,
}

struct Matcher<'a> {
    nfa: &'a Nfa,
    up: Cow<'a, [u8]>,
    len: usize,
    newline_anchor: bool,
    dot_newline: bool,
    tip: u32,
    end_ctx: u32,
    visited: HashSet<(usize, u32)>,
}

fn is_word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

impl<'a> Matcher<'a> {
    fn ctx_char(&self, idx: usize) -> u32 {
        if idx >= self.len {
            return self.end_ctx;
        }
        let c = self.up[idx];
        if is_word_char(c) {
            CONTEXT_WORD
        } else if c == b'\n' && self.newline_anchor {
            CONTEXT_NEWLINE
        } else {
            0
        }
    }

    fn anchor_ok(&self, c: u32, idx: usize) -> bool {
        let prev = if idx == 0 {
            self.tip
        } else {
            self.ctx_char(idx - 1)
        };
        let next = self.ctx_char(idx);
        let bad_prev = (c & PREV_WORD_CONSTRAINT != 0 && prev & CONTEXT_WORD == 0)
            || (c & PREV_NOTWORD_CONSTRAINT != 0 && prev & CONTEXT_WORD != 0)
            || (c & PREV_NEWLINE_CONSTRAINT != 0 && prev & CONTEXT_NEWLINE == 0)
            || (c & PREV_BEGBUF_CONSTRAINT != 0 && prev & CONTEXT_BEGBUF == 0);
        let bad_next = (c & NEXT_WORD_CONSTRAINT != 0 && next & CONTEXT_WORD == 0)
            || (c & NEXT_NOTWORD_CONSTRAINT != 0 && next & CONTEXT_WORD != 0)
            || (c & NEXT_NEWLINE_CONSTRAINT != 0 && next & CONTEXT_NEWLINE == 0)
            || (c & NEXT_ENDBUF_CONSTRAINT != 0 && next & CONTEXT_ENDBUF == 0);
        !(bad_prev || bad_next)
    }

    /// glibc `check_node_accept` for the single byte at `idx` (`idx < len`).
    fn accepts(&self, node: usize, idx: usize) -> bool {
        let ch = self.up[idx];
        match self.nfa.nodes[node].kind {
            Kind::Char(c) => c == ch,
            Kind::Set(s) => self.nfa.sets[s][ch as usize],
            Kind::Period => !((ch == b'\n' && !self.dot_newline) || ch == 0),
            _ => false,
        }
    }

    /// Context a DFA state reached by consuming byte `ch` is built with (glibc `build_trtable`:
    /// a consumed newline always gives CONTEXT_NEWLINE, even without REG_NEWLINE).
    fn dfa_char_ctx(ch: u8) -> u32 {
        if is_word_char(ch) {
            CONTEXT_WORD
        } else if ch == b'\n' {
            CONTEXT_NEWLINE
        } else {
            0
        }
    }

    /// The constraint of the (possibly cloned) node `(n, k)`: the constraint inherited from the
    /// anchors in front of it plus its own, if it is an anchor.
    fn node_constraint(&self, n: usize, k: u32) -> u32 {
        match self.nfa.nodes[n].kind {
            Kind::Anchor(c) => k | c,
            _ => k,
        }
    }

    /// Epsilon successors of the node `(n, k)`. glibc clones the closure behind a constrained
    /// node (so that it inherits the constraint) only when the destination is not itself a node
    /// of a duplicated tree (`{m,n}` / `+` copies): a glibc quirk reproduced here.
    fn eps_succs(&self, n: usize, k: u32, out: &mut [(usize, u32); 2]) -> usize {
        let node = &self.nfa.nodes[n];
        match node.kind {
            Kind::Anchor(c) => {
                out[0] = (
                    node.ed[0],
                    if self.nfa.nodes[node.ed[0]].dup {
                        k
                    } else {
                        k | c
                    },
                );
                1
            }
            Kind::Alt | Kind::Star => {
                for j in 0..node.ned {
                    out[j] = (node.ed[j], k);
                }
                node.ned
            }
            Kind::Open(_) | Kind::Close(_) => {
                out[0] = (node.ed[0], k);
                1
            }
            _ => 0,
        }
    }

    /// glibc `re_acquire_state_context` for the seed nodes `seeds` and context `ctx`: the
    /// unfiltered epsilon closure (nodes carry the anchor constraints accumulated on the way, like
    /// glibc's duplicated nodes), the `halt` / `has_constraint` flags of `create_cd_newstate`.
    fn build_state(&mut self, seeds: &[usize], ctx: u32) -> Option<DState> {
        self.visited.clear();
        let mut stack: Vec<(usize, u32)> = seeds.iter().map(|&n| (n, 0)).collect();
        let mut e: Vec<(usize, u32)> = Vec::new();
        while let Some((n, k)) = stack.pop() {
            if !self.visited.insert((n, k)) {
                continue;
            }
            e.push((n, k));
            let mut o = [(0, 0); 2];
            let c = self.eps_succs(n, k, &mut o);
            stack.extend_from_slice(&o[..c]);
        }
        if e.is_empty() {
            return None;
        }
        e.sort_unstable();
        let has_constraint = e.iter().any(|&(n, k)| self.node_constraint(n, k) != 0);
        let halt = e.iter().any(|&(n, _)| self.nfa.nodes[n].kind == Kind::End);
        Some(DState {
            e,
            ctx: if has_constraint { ctx } else { 0 },
            halt,
            has_constraint,
        })
    }

    /// The nodes of `st` that survive the PREV_* constraints of its context.
    fn survivors(&self, st: &DState) -> Vec<(usize, u32)> {
        let prev = st.ctx;
        st.e.iter()
            .copied()
            .filter(|&(n, k)| {
                let k = self.node_constraint(n, k);
                !((k & PREV_WORD_CONSTRAINT != 0 && prev & CONTEXT_WORD == 0)
                    || (k & PREV_NOTWORD_CONSTRAINT != 0 && prev & CONTEXT_WORD != 0)
                    || (k & PREV_NEWLINE_CONSTRAINT != 0 && prev & CONTEXT_NEWLINE == 0)
                    || (k & PREV_BEGBUF_CONSTRAINT != 0 && prev & CONTEXT_BEGBUF == 0))
            })
            .collect()
    }

    /// glibc `check_halt_state_context`: the first END node of the state whose NEXT_* constraints
    /// hold (plain END before clones).
    fn halt_node(&self, st: &DState, idx: usize) -> Option<(usize, u32)> {
        self.survivors(st)
            .into_iter()
            .filter(|&(n, k)| {
                self.nfa.nodes[n].kind == Kind::End && (k == 0 || self.next_ok(k, idx))
            })
            .min_by_key(|&(_, k)| k)
    }

    /// The NEXT_* half of a constraint against the exact context at `idx`.
    fn next_ok(&self, c: u32, idx: usize) -> bool {
        let next = self.ctx_char(idx);
        !((c & NEXT_WORD_CONSTRAINT != 0 && next & CONTEXT_WORD == 0)
            || (c & NEXT_NOTWORD_CONSTRAINT != 0 && next & CONTEXT_WORD != 0)
            || (c & NEXT_NEWLINE_CONSTRAINT != 0 && next & CONTEXT_NEWLINE == 0)
            || (c & NEXT_ENDBUF_CONSTRAINT != 0 && next & CONTEXT_ENDBUF == 0))
    }

    /// A consuming node under accumulated constraint `k` (glibc `build_trtable`, which filters
    /// the accepted bytes by the NEXT_* constraints without looking at REG_NEWLINE).
    fn accepts_k(&self, n: usize, k: u32, idx: usize) -> bool {
        if !matches!(
            self.nfa.nodes[n].kind,
            Kind::Char(_) | Kind::Period | Kind::Set(_)
        ) || !self.accepts(n, idx)
        {
            return false;
        }
        let ch = self.up[idx];
        if k & NEXT_NEWLINE_CONSTRAINT != 0 && ch != b'\n' {
            return false;
        }
        if k & NEXT_ENDBUF_CONSTRAINT != 0 {
            return false;
        }
        if k & NEXT_WORD_CONSTRAINT != 0 && !is_word_char(ch) {
            return false;
        }
        if k & NEXT_NOTWORD_CONSTRAINT != 0 && is_word_char(ch) {
            return false;
        }
        true
    }

    fn initial_state(&mut self, start: usize) -> Option<DState> {
        let ctx0 = if start == 0 {
            self.tip
        } else {
            self.ctx_char(start - 1)
        };
        self.build_state(&[self.nfa.init], ctx0)
    }

    /// The DFA transition on the byte at `idx`.
    fn transit(&mut self, cur: &DState, idx: usize) -> Option<DState> {
        let mut seeds: Vec<usize> = Vec::new();
        for (n, k) in self.survivors(cur) {
            if self.accepts_k(n, k, idx) {
                seeds.push(self.nfa.nodes[n].next);
            }
        }
        if seeds.is_empty() {
            return None;
        }
        seeds.sort_unstable();
        seeds.dedup();
        self.build_state(&seeds, Self::dfa_char_ctx(self.up[idx]))
    }

    // C: regexec.c:check_matching (no back references, `p_match_first != NULL`).
    /// Returns the longest match end found from `start` (if any) and glibc's `next_start_idx`
    /// (the number of bytes during which the DFA stayed in its initial state), which
    /// `re_search_internal` adds to `match_first` -- also after a successful match that was only
    /// found by the initial halt check (a glibc quirk reproduced here).
    fn check_matching(&mut self, start: usize) -> (Option<usize>, usize) {
        let mut match_last = None;
        let mut cur = match self.initial_state(start) {
            Some(s) => s,
            None => return (None, 0),
        };
        let mut at_init_state = true;
        let mut p_match_first = true;
        let mut next_start_idx = 0usize;
        let mut idx = start;
        if cur.halt && (!cur.has_constraint || self.halt_node(&cur, idx).is_some()) {
            match_last = Some(idx);
        }
        while idx < self.len {
            let next = match self.transit(&cur, idx) {
                Some(n) => n,
                None => break,
            };
            idx += 1;
            if at_init_state {
                if next == cur {
                    next_start_idx = idx - start;
                } else {
                    at_init_state = false;
                }
            }
            cur = next;
            if cur.halt && (!cur.has_constraint || self.halt_node(&cur, idx).is_some()) {
                match_last = Some(idx);
                p_match_first = false;
            }
        }
        (match_last, if p_match_first { next_start_idx } else { 0 })
    }

    // C: regexec.c:prune_impossible_nodes + set_regs (without back references)
    fn set_regs(&mut self, start: usize, last: usize, nmatch: usize) -> Option<Vec<Reg>> {
        let nfa = self.nfa;
        // The state log: the surviving (node, constraint) pairs of the DFA state at each index.
        let mut log: Vec<Vec<(usize, u32)>> = Vec::with_capacity(last - start + 1);
        let mut st = self.initial_state(start)?;
        let mut last_node = None;
        for idx in start..=last {
            log.push(self.survivors(&st));
            if idx == last {
                last_node = self.halt_node(&st, idx);
                break;
            }
            st = self.transit(&st, idx)?;
        }
        let last_node = last_node?;

        // Sift backwards: keep the pairs from which `last_node` at `last` is reachable.
        let mut alive: Vec<HashSet<(usize, u32)>> = vec![HashSet::new(); last - start + 1];
        for idx in (start..=last).rev() {
            let li = idx - start;
            let pairs = &log[li];
            let mut preds: std::collections::HashMap<(usize, u32), Vec<(usize, u32)>> =
                std::collections::HashMap::new();
            let mut queue: Vec<(usize, u32)> = Vec::new();
            let inset: HashSet<(usize, u32)> = pairs.iter().copied().collect();
            let mut seen: HashSet<(usize, u32)> = HashSet::new();
            for &(n, k) in pairs {
                let node = &nfa.nodes[n];
                if node.kind == Kind::End {
                    if idx == last && (n, k) == last_node {
                        seen.insert((n, k));
                        queue.push((n, k));
                    }
                } else if node.kind.is_epsilon() {
                    let mut o = [(0, 0); 2];
                    let c = self.eps_succs(n, k, &mut o);
                    for &s in &o[..c] {
                        if inset.contains(&s) {
                            preds.entry(s).or_default().push((n, k));
                        }
                    }
                } else if idx < last
                    && self.accepts(n, idx)
                    && (k == 0 || self.next_ok(k, idx))
                    && alive[li + 1].contains(&(node.next, 0))
                {
                    seen.insert((n, k));
                    queue.push((n, k));
                }
            }
            while let Some(x) = queue.pop() {
                if let Some(ps) = preds.get(&x) {
                    for &p in ps {
                        if seen.insert(p) {
                            queue.push(p);
                        }
                    }
                }
            }
            alive[li] = seen;
        }

        let is_alive = |idx: usize, p: (usize, u32)| alive[idx - start].contains(&p);
        let mut cur = (nfa.init, 0u32);
        if !is_alive(start, cur) {
            return None;
        }
        let mut regs: Vec<Reg> = vec![(-1, -1); nmatch];
        regs[0] = (start as i64, last as i64);
        let mut prev = regs.clone();
        let mut idx = start;
        let mut eps_via: HashSet<(usize, u32)> = HashSet::new();
        while idx <= last {
            update_regs(nfa, &mut regs, &mut prev, cur.0, idx, nmatch);
            if idx == last && cur == last_node {
                break;
            }
            let node = nfa.nodes[cur.0];
            let next;
            if node.kind.is_epsilon() {
                eps_via.insert(cur);
                let mut o = [(0, 0); 2];
                let c = self.eps_succs(cur.0, cur.1, &mut o);
                let mut dest = None;
                let mut chosen = None;
                for &cand in &o[..c] {
                    if !is_alive(idx, cand) {
                        continue;
                    }
                    match dest {
                        None => dest = Some(cand),
                        Some(d) => {
                            if eps_via.contains(&d) {
                                chosen = Some(cand);
                            }
                            break;
                        }
                    }
                }
                next = chosen.or(dest);
            } else if idx < self.len
                && self.accepts(cur.0, idx)
                && (cur.1 == 0 || self.next_ok(cur.1, idx))
            {
                idx += 1;
                eps_via.clear();
                next = Some((node.next, 0));
            } else {
                next = None;
            }
            cur = next?;
        }
        Some(regs)
    }

    // -----------------------------------------------------------------------------------------
    // back references

    fn bt_key(&self, node: usize, idx: usize, raw: &[Reg]) -> Vec<i64> {
        let mut k = Vec::with_capacity(2 + 2 * self.nfa.bkref_groups.len());
        k.push(node as i64);
        k.push(idx as i64);
        for &g in &self.nfa.bkref_groups {
            let r = raw[g + 1];
            k.push(r.0);
            k.push(r.1);
        }
        k
    }

    /// Explore the paths from `start`. With `want == None` return the longest end that any
    /// valid path reaches; with `Some(e)` return the registers of the first path (priority
    /// order) that ends exactly at `e`. Back references compare against the plain "last
    /// iteration" span of the group (`raw`), which is what glibc's sub-match search accepts in
    /// all but pathological cases; the reported registers follow `update_regs`.
    fn bt_search(&mut self, start: usize, want: Option<usize>) -> Option<(usize, Vec<Reg>)> {
        let nfa = self.nfa;
        let nreg = nfa.nsub + 1;
        let mut regs0: Vec<Reg> = vec![(-1, -1); nreg];
        regs0[0] = (start as i64, -1);
        let mut visited: HashSet<Vec<i64>> = HashSet::new();
        type Frame = (usize, usize, Vec<Reg>, Vec<Reg>, Vec<Reg>);
        let mut stack: Vec<Frame> = vec![(nfa.init, start, regs0.clone(), regs0.clone(), regs0)];
        let mut best: Option<(usize, Vec<Reg>)> = None;
        let mut budget = BT_BUDGET;
        while let Some((node_i, idx, mut regs, mut prev, mut raw)) = stack.pop() {
            if budget == 0 {
                return None;
            }
            budget -= 1;
            let key = self.bt_key(node_i, idx, &raw);
            if !visited.insert(key) {
                continue;
            }
            let node = nfa.nodes[node_i];
            update_regs(nfa, &mut regs, &mut prev, node_i, idx, nreg);
            match node.kind {
                Kind::Open(k) => raw[k + 1] = (idx as i64, -1),
                Kind::Close(k) => raw[k + 1].1 = idx as i64,
                _ => {}
            }
            match node.kind {
                Kind::End => match want {
                    None => {
                        if best.as_ref().is_none_or(|b| idx > b.0) {
                            best = Some((idx, Vec::new()));
                        }
                    }
                    Some(w) => {
                        if idx == w {
                            return Some((idx, regs));
                        }
                    }
                },
                Kind::Anchor(c) => {
                    if self.anchor_ok(c, idx) {
                        stack.push((node.ed[0], idx, regs, prev, raw));
                    }
                }
                Kind::Alt | Kind::Star => {
                    for k in (0..node.ned).rev() {
                        stack.push((node.ed[k], idx, regs.clone(), prev.clone(), raw.clone()));
                    }
                }
                Kind::Open(_) | Kind::Close(_) => stack.push((node.ed[0], idx, regs, prev, raw)),
                Kind::Char(_) | Kind::Period | Kind::Set(_) => {
                    if idx < self.len && self.accepts(node_i, idx) {
                        stack.push((node.next, idx + 1, regs, prev, raw));
                    }
                }
                Kind::BackRef(k) => {
                    let (so, eo) = raw[k + 1];
                    if so < 0 || eo < 0 {
                        continue;
                    }
                    let n = (eo - so) as usize;
                    if n == 0 {
                        stack.push((node.next, idx, regs, prev, raw));
                    } else if idx + n <= self.len
                        && self.up[so as usize..eo as usize] == self.up[idx..idx + n]
                    {
                        stack.push((node.next, idx + n, regs, prev, raw));
                    }
                }
            }
        }
        best
    }
}

// C: regexec.c:update_regs
fn update_regs(
    nfa: &Nfa,
    regs: &mut [Reg],
    prev: &mut [Reg],
    cur_node: usize,
    cur_idx: usize,
    nmatch: usize,
) {
    let node = &nfa.nodes[cur_node];
    let ci = cur_idx as i64;
    match node.kind {
        Kind::Open(k) => {
            let reg_num = k + 1;
            if reg_num < nmatch {
                regs[reg_num] = (ci, -1);
            }
        }
        Kind::Close(k) => {
            let reg_num = k + 1;
            if reg_num < nmatch {
                if regs[reg_num].0 < ci {
                    regs[reg_num].1 = ci;
                    prev[..nmatch].copy_from_slice(&regs[..nmatch]);
                } else if node.opt && prev[reg_num].0 != -1 {
                    regs[..nmatch].copy_from_slice(&prev[..nmatch]);
                } else {
                    regs[reg_num].1 = ci;
                }
            }
        }
        _ => {}
    }
}

/// `regexec(re, text, nmatch, pmatch, eflags)` with `start = 0`.
pub(crate) fn exec(
    nfa: &Nfa,
    flags: &Flags,
    text: &[u8],
    nmatch: usize,
    eflags: u32,
) -> Option<Vec<Option<(usize, usize)>>> {
    let up: Cow<[u8]> = if flags.icase {
        Cow::Owned(text.iter().map(|b| b.to_ascii_uppercase()).collect())
    } else {
        Cow::Borrowed(text)
    };
    let len = text.len();
    let mut m = Matcher {
        nfa,
        up,
        len,
        newline_anchor: flags.newline,
        dot_newline: !flags.newline,
        tip: if eflags & REG_NOTBOL != 0 {
            CONTEXT_BEGBUF
        } else {
            CONTEXT_NEWLINE | CONTEXT_BEGBUF
        },
        end_ctx: if eflags & REG_NOTEOL != 0 {
            CONTEXT_ENDBUF
        } else {
            CONTEXT_NEWLINE | CONTEXT_ENDBUF
        },
        visited: HashSet::new(),
    };
    // nmatch is clamped to the number of groups + 1, the rest is reported as unset.
    let eff = nmatch.min(nfa.nsub + 1);

    let mut found: Option<(usize, usize, usize, Option<Vec<Reg>>)> = None;
    if nfa.nbackref == 0 {
        let mut start = 0usize;
        while start <= len {
            let (r, shift) = m.check_matching(start);
            if let Some(last) = r {
                found = Some((start, last, shift, None));
                break;
            }
            start += shift + 1;
        }
    } else {
        for start in 0..=len {
            if let Some((last, _)) = m.bt_search(start, None) {
                match m.bt_search(start, Some(last)) {
                    Some((_, regs)) => {
                        found = Some((start, last, 0, Some(regs)));
                        break;
                    }
                    None => continue,
                }
            }
        }
    }
    let (start, last, shift, bt_regs) = found?;

    let mut pm: Vec<Reg> = vec![(-1, -1); eff.max(1)];
    pm[0] = (start as i64, last as i64);
    if eff > 1 {
        match bt_regs {
            Some(regs) => {
                for i in 1..eff {
                    pm[i] = regs[i];
                }
            }
            None => {
                let r = m.set_regs(start, last, eff)?;
                pm = r;
            }
        }
        if let Some(map) = &nfa.subexp_map {
            for reg_idx in 0..eff.saturating_sub(1) {
                if map[reg_idx] != reg_idx {
                    pm[reg_idx + 1] = pm[map[reg_idx] + 1];
                }
            }
        }
    }
    let mut out: Vec<Option<(usize, usize)>> = Vec::with_capacity(nmatch);
    for i in 0..nmatch {
        if i < eff {
            let (so, eo) = pm[i];
            out.push(if so >= 0 && eo >= 0 {
                Some((so as usize + shift, eo as usize + shift))
            } else {
                None
            });
        } else {
            out.push(None);
        }
    }
    Some(out)
}
