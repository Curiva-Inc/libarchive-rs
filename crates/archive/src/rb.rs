//! Red-black tree used by the mtree, xar and zip readers/writers.
//!
//! C: libarchive/archive_rb.c, archive_rb.h (NetBSD `rb.c`).
//!
//! The C tree is intrusive (nodes embedded in the user's struct, linked by
//! raw pointers).  This port keeps the *algorithm* exactly (same insertion
//! and removal rebalancing, hence the same tree shape after every operation
//! and the same in-order iteration), but stores the items in an arena owned
//! by the tree and hands out stable [`NodeId`] handles that play the role of
//! the `struct archive_rb_node *` pointers:
//!
//! * `__archive_rb_tree_insert_node`   -> [`RbTree::insert_node`]
//! * `__archive_rb_tree_remove_node`   -> [`RbTree::remove_node`]
//! * `__archive_rb_tree_find_node*`    -> [`RbTree::find_node`], `find_node_geq`, `find_node_leq`
//! * `__archive_rb_tree_iterate`       -> [`RbTree::iterate`] (and `min`/`max`/`next`/`prev`)
//!
//! A `NodeId` stays valid until its node is removed (removing other nodes,
//! including during iteration, never invalidates it).  Ids of removed nodes
//! may be reused by later insertions.
//!
//! Comparison callbacks keep the C sign convention: `compare_nodes(a, b)` and
//! `compare_key(node, key)` return a positive value if the first argument
//! orders *before* the second (node < key), a negative value if after, and 0
//! if they are considered the same.

pub const ARCHIVE_RB_DIR_LEFT: usize = 0;
pub const ARCHIVE_RB_DIR_RIGHT: usize = 1;

const NIL: usize = usize::MAX;

/// Handle of a node inside an [`RbTree`] (the analogue of the C node pointer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(usize);

/// `struct archive_rb_tree_ops`
// C: libarchive/archive_rb.h:79
pub struct RbTreeOps<T, K: ?Sized> {
    pub compare_nodes: fn(&T, &T) -> i32,
    pub compare_key: fn(&T, &K) -> i32,
}

// Manual impls: derive would add unwanted `T: Clone`/`K: Clone` bounds.
impl<T, K: ?Sized> Clone for RbTreeOps<T, K> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T, K: ?Sized> Copy for RbTreeOps<T, K> {}

struct Node<T> {
    item: Option<T>,
    ch: [usize; 2],
    /// Father, or `NIL` for the root (the C points it at the tree's root slot).
    father: usize,
    /// RB_FLAG_POSITION: true when this node is its father's right child.
    right: bool,
    /// RB_FLAG_RED
    red: bool,
}

/// `struct archive_rb_tree`, owning its items.
pub struct RbTree<T, K: ?Sized = T> {
    nodes: Vec<Node<T>>,
    free: Vec<usize>,
    root: usize,
    ops: RbTreeOps<T, K>,
    len: usize,
}

impl<T, K: ?Sized> RbTree<T, K> {
    /// `__archive_rb_tree_init`
    // C: libarchive/archive_rb.c:94
    pub fn new(ops: RbTreeOps<T, K>) -> Self {
        RbTree {
            nodes: Vec::new(),
            free: Vec::new(),
            root: NIL,
            ops,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow the item of a live node.
    pub fn get(&self, id: NodeId) -> &T {
        self.nodes[id.0].item.as_ref().expect("stale NodeId")
    }

    /// Mutably borrow the item of a live node.  The caller must not change
    /// anything the comparison callbacks look at.
    pub fn get_mut(&mut self, id: NodeId) -> &mut T {
        self.nodes[id.0].item.as_mut().expect("stale NodeId")
    }

    // ---- flag helpers (the RB_* macros) ----

    #[inline]
    fn red_p(&self, n: usize) -> bool {
        n != NIL && self.nodes[n].red
    }
    #[inline]
    fn black_p(&self, n: usize) -> bool {
        !self.red_p(n)
    }
    #[inline]
    fn father(&self, n: usize) -> usize {
        self.nodes[n].father
    }
    #[inline]
    fn set_father(&mut self, n: usize, f: usize) {
        if n != NIL {
            self.nodes[n].father = f;
        }
    }
    #[inline]
    fn position(&self, n: usize) -> usize {
        usize::from(self.nodes[n].right)
    }
    #[inline]
    fn set_position(&mut self, n: usize, pos: usize) {
        if n != NIL {
            self.nodes[n].right = pos != 0;
        }
    }
    #[inline]
    fn child(&self, n: usize, dir: usize) -> usize {
        self.nodes[n].ch[dir]
    }
    /// `father->rb_nodes[which] = c`, where a NIL father means the tree root.
    #[inline]
    fn set_child(&mut self, father: usize, which: usize, c: usize) {
        if father == NIL {
            self.root = c;
        } else {
            self.nodes[father].ch[which] = c;
        }
    }
    #[inline]
    fn mark_red(&mut self, n: usize) {
        self.nodes[n].red = true;
    }
    #[inline]
    fn mark_black(&mut self, n: usize) {
        self.nodes[n].red = false;
    }
    #[inline]
    fn childless_p(&self, n: usize) -> bool {
        n == NIL || (self.nodes[n].ch[0] == NIL && self.nodes[n].ch[1] == NIL)
    }
    #[inline]
    fn twochildren_p(&self, n: usize) -> bool {
        n != NIL && self.nodes[n].ch[0] != NIL && self.nodes[n].ch[1] != NIL
    }
    /// RB_COPY_PROPERTIES(dst, src): copy the position and red flags.
    #[inline]
    fn copy_properties(&mut self, dst: usize, src: usize) {
        let (r, p) = (self.nodes[src].red, self.nodes[src].right);
        self.nodes[dst].red = r;
        self.nodes[dst].right = p;
    }
    /// RB_SWAP_PROPERTIES(a, b)
    #[inline]
    fn swap_properties(&mut self, a: usize, b: usize) {
        let (ar, ap) = (self.nodes[a].red, self.nodes[a].right);
        let (br, bp) = (self.nodes[b].red, self.nodes[b].right);
        self.nodes[a].red = br;
        self.nodes[a].right = bp;
        self.nodes[b].red = ar;
        self.nodes[b].right = ap;
    }

    // ---- lookup ----

    /// `__archive_rb_tree_find_node`
    // C: libarchive/archive_rb.c:101
    pub fn find_node(&self, key: &K) -> Option<NodeId> {
        let mut parent = self.root;
        while parent != NIL {
            let diff = (self.ops.compare_key)(self.nodes[parent].item.as_ref()?, key);
            if diff == 0 {
                return Some(NodeId(parent));
            }
            parent = self.nodes[parent].ch[usize::from(diff > 0)];
        }
        None
    }

    /// `__archive_rb_tree_find_node_geq`
    // C: libarchive/archive_rb.c:117
    pub fn find_node_geq(&self, key: &K) -> Option<NodeId> {
        let mut parent = self.root;
        let mut last = NIL;
        while parent != NIL {
            let diff = (self.ops.compare_key)(self.nodes[parent].item.as_ref()?, key);
            if diff == 0 {
                return Some(NodeId(parent));
            }
            if diff < 0 {
                last = parent;
            }
            parent = self.nodes[parent].ch[usize::from(diff > 0)];
        }
        (last != NIL).then_some(NodeId(last))
    }

    /// `__archive_rb_tree_find_node_leq`
    // C: libarchive/archive_rb.c:136
    pub fn find_node_leq(&self, key: &K) -> Option<NodeId> {
        let mut parent = self.root;
        let mut last = NIL;
        while parent != NIL {
            let diff = (self.ops.compare_key)(self.nodes[parent].item.as_ref()?, key);
            if diff == 0 {
                return Some(NodeId(parent));
            }
            if diff > 0 {
                last = parent;
            }
            parent = self.nodes[parent].ch[usize::from(diff > 0)];
        }
        (last != NIL).then_some(NodeId(last))
    }

    // ---- insertion ----

    /// `__archive_rb_tree_insert_node`.  Returns the new node's id, or gives
    /// the item back (`Err`) when a node comparing equal is already present
    /// (the C returns 0 and leaves the tree untouched).
    // C: libarchive/archive_rb.c:153
    pub fn insert_node(&mut self, item: T) -> Result<NodeId, T> {
        let mut tmp = self.root;
        // `parent == NIL` stands for the C's fake parent (&rbt->rbt_root).
        let mut parent = NIL;
        let mut position = ARCHIVE_RB_DIR_LEFT;

        // Find out where to place this new leaf.
        while tmp != NIL {
            let diff = (self.ops.compare_nodes)(self.nodes[tmp].item.as_ref().expect("live"), &item);
            if diff == 0 {
                // Node already exists; don't insert.
                return Err(item);
            }
            parent = tmp;
            position = usize::from(diff > 0);
            tmp = self.nodes[parent].ch[position];
        }

        // Initialize the node and insert as a leaf into the tree.
        let node = Node {
            item: Some(item),
            ch: [NIL, NIL],
            father: parent,
            right: position != 0,
            red: false,
        };
        let self_id = if let Some(i) = self.free.pop() {
            self.nodes[i] = node;
            i
        } else {
            self.nodes.push(node);
            self.nodes.len() - 1
        };
        self.len += 1;

        let rebalance;
        if parent == NIL {
            self.mark_black(self_id); // root is always black
            rebalance = false;
        } else {
            // All new nodes are colored red.  We only need to rebalance if
            // our parent is also red.
            self.mark_red(self_id);
            rebalance = self.red_p(parent);
        }
        // self->rb_left = self->rb_right = parent->rb_nodes[position] (NIL).
        self.set_child(parent, position, self_id);

        // Rebalance tree after insertion.
        if rebalance {
            self.insert_rebalance(self_id);
        }
        Ok(NodeId(self_id))
    }

    /// Swap the location and colors of `old_father` and its child at `which`
    /// (the rotation function).
    // C: libarchive/archive_rb.c:222 (__archive_rb_tree_reparent_nodes)
    fn reparent_nodes(&mut self, old_father: usize, which: usize) {
        let other = which ^ 1;
        let grandpa = self.father(old_father);
        let old_child = self.child(old_father, which);
        let new_father = old_child;
        let new_child = old_father;

        if new_father == NIL {
            return;
        }
        // Exchange descendant linkages.
        let pos = self.position(old_father);
        self.set_child(grandpa, pos, new_father);
        let oc_other = self.child(old_child, other);
        self.nodes[new_child].ch[which] = oc_other;
        self.nodes[new_father].ch[other] = new_child;

        // Update ancestor linkages.
        self.set_father(new_father, grandpa);
        self.set_father(new_child, new_father);

        // Exchange properties between new_father and new_child.  The only
        // change is that new_child's position is now on the other side.
        self.swap_properties(new_father, new_child);
        self.set_position(new_child, other);

        // Make sure to reparent the new child to ourself.
        let nc = self.child(new_child, which);
        if nc != NIL {
            self.set_father(nc, new_child);
            self.set_position(nc, which);
        }
    }

    // C: libarchive/archive_rb.c:263 (__archive_rb_tree_insert_rebalance)
    fn insert_rebalance(&mut self, mut self_id: usize) {
        let mut father = self.father(self_id);
        let mut grandpa;
        let mut uncle;
        let mut which;
        let mut other;

        loop {
            // We are red and our parent is red, therefore we must have a
            // grandfather and he must be black.
            grandpa = self.father(father);
            which = usize::from(father == self.child(grandpa, ARCHIVE_RB_DIR_RIGHT));
            other = which ^ 1;
            uncle = self.child(grandpa, other);

            if self.black_p(uncle) {
                break;
            }

            // Case 1: our uncle is red.  Invert the colors of our parent and
            // uncle and make our grandparent red; then solve the problem up
            // at his level.
            self.mark_black(uncle);
            self.mark_black(father);
            if self.root == grandpa {
                // If our grandpa is root, don't bother setting him to red.
                return;
            }
            self.mark_red(grandpa);
            self_id = grandpa;
            father = self.father(self_id);
            if self.black_p(father) {
                // If our great-grandpa is black, we're done.
                return;
            }
        }

        // Case 2&3: our uncle is black.
        if self_id == self.child(father, other) {
            // Case 2: we are on the same side as our uncle.  Swap ourselves
            // with our parent so this case becomes case 3.
            self.reparent_nodes(father, other);
        }
        // Case 3: we are opposite a child of a black uncle.  Swap our parent
        // and grandparent.
        self.reparent_nodes(grandpa, which);

        // Final step: Set the root to black.
        let root = self.root;
        self.mark_black(root);
    }

    // C: libarchive/archive_rb.c:331 (__archive_rb_tree_prune_node)
    fn prune_node(&mut self, self_id: usize, rebalance: bool) {
        let which = self.position(self_id);
        let father = self.father(self_id);

        // Since we are childless, we know that self->rb_left is the sentinel.
        let left = self.child(self_id, ARCHIVE_RB_DIR_LEFT);
        self.set_child(father, which, left);

        // Rebalance if requested.
        if rebalance {
            self.removal_rebalance(father, which);
        }
    }

    /// When deleting an interior node.
    // C: libarchive/archive_rb.c:354 (__archive_rb_tree_swap_prune_and_rebalance)
    fn swap_prune_and_rebalance(&mut self, self_id: usize, standin: usize) {
        let standin_which = self.position(standin);
        let mut standin_other = standin_which ^ 1;
        let standin_son;
        let mut standin_father = self.father(standin);
        let mut rebalance = self.black_p(standin);

        if standin_father == self_id {
            // As a child of self, any children would be opposite of our parent.
            standin_son = self.child(standin, standin_which);
        } else {
            // Since we aren't a child of self, any children would be on the
            // same side as our parent.
            standin_son = self.child(standin, standin_other);
        }

        if self.red_p(standin_son) {
            // We know we have a red child so if we flip it to black we don't
            // have to rebalance.
            self.mark_black(standin_son);
            rebalance = false;

            if standin_father != self_id {
                // Change the son's parentage to point to his grandpa.
                self.set_father(standin_son, standin_father);
                self.set_position(standin_son, standin_which);
            }
        }

        if standin_father == self_id {
            // If we are about to delete the standin's father, then when we
            // call rebalance, we need to use ourselves as our father.  Also,
            // since we are our standin's father we only need to reparent the
            // standin's brother.
            standin_father = standin;
        } else {
            // Sever standin's connection to his father.
            self.nodes[standin_father].ch[standin_which] = standin_son;
            // Adopt the far son.
            let far = self.child(self_id, standin_other);
            self.nodes[standin].ch[standin_other] = far;
            self.set_father(far, standin);
            // Use standin_other because we need to preserve standin_which
            // for the removal_rebalance.
            standin_other = standin_which;
        }

        // Move the only remaining son to our standin.  If our standin is our
        // son, this will be the only son needed to be moved.
        let son = self.child(self_id, standin_other);
        self.nodes[standin].ch[standin_other] = son;
        self.set_father(son, standin);

        // Now copy the result of self to standin and then replace self with
        // standin in the tree.
        self.copy_properties(standin, self_id);
        let sf = self.father(self_id);
        self.set_father(standin, sf);
        let pos = self.position(standin);
        self.set_child(sf, pos, standin);

        if rebalance {
            self.removal_rebalance(standin_father, standin_which);
        }
    }

    // C: libarchive/archive_rb.c:441 (__archive_rb_tree_prune_blackred_branch)
    fn prune_blackred_branch(&mut self, self_id: usize, which: usize) {
        let father = self.father(self_id);
        let son = self.child(self_id, which);

        // Remove ourselves from the tree and give our former child our
        // properties (position, color, root).
        self.copy_properties(son, self_id);
        let pos = self.position(son);
        self.set_child(father, pos, son);
        self.set_father(son, father);
    }

    /// `__archive_rb_tree_remove_node`: unlink the node and return its item.
    // C: libarchive/archive_rb.c:459
    pub fn remove_node(&mut self, id: NodeId) -> T {
        let self_id = id.0;
        assert!(self.nodes[self_id].item.is_some(), "stale NodeId");
        self.remove_links(self_id);
        self.len -= 1;
        self.free.push(self_id);
        let n = &mut self.nodes[self_id];
        n.ch = [NIL, NIL];
        n.father = NIL;
        n.item.take().expect("live")
    }

    fn remove_links(&mut self, self_id: usize) {
        // A childless red node or a childless root node is simply pruned.
        if self.childless_p(self_id) {
            let rebalance = self.black_p(self_id) && self.root != self_id;
            self.prune_node(self_id, rebalance);
            return;
        }
        if !self.twochildren_p(self_id) {
            // The node we are deleting is black and has one red child.
            let which = if self.child(self_id, ARCHIVE_RB_DIR_LEFT) == NIL {
                ARCHIVE_RB_DIR_RIGHT
            } else {
                ARCHIVE_RB_DIR_LEFT
            };
            self.prune_blackred_branch(self_id, which);
            return;
        }

        // We invert these because we prefer to remove from the inside of
        // the tree.
        let which = self.position(self_id) ^ 1;

        // Find the node closest to us opposite of our parent; swap it with
        // ourself, "prune" it, and rebalance, if needed.
        let standin = self.iterate_raw(self_id, which);
        self.swap_prune_and_rebalance(self_id, standin);
    }

    // C: libarchive/archive_rb.c:517 (__archive_rb_tree_removal_rebalance)
    fn removal_rebalance(&mut self, mut parent: usize, mut which: usize) {
        while self.black_p(self.child(parent, which)) {
            let other = which ^ 1;
            let mut brother = self.child(parent, other);

            if brother == NIL {
                return; // The tree may be broken.
            }
            // For cases 1, 2a, and 2b, our brother's children must be black
            // and our father must be black.
            if self.black_p(parent)
                && self.black_p(self.child(brother, ARCHIVE_RB_DIR_LEFT))
                && self.black_p(self.child(brother, ARCHIVE_RB_DIR_RIGHT))
            {
                if self.red_p(brother) {
                    // Case 1: our brother is red, swap its position (and
                    // colors) with our parent.
                    self.reparent_nodes(parent, other);
                    brother = self.child(parent, other);
                    if brother == NIL {
                        return; // The tree may be broken.
                    }
                } else {
                    // Both our parent and brother are black.  Change our
                    // brother to red, advance up rank and go through the
                    // loop again.
                    self.mark_red(brother);
                    if self.root == parent {
                        return; // root == parent == black
                    }
                    which = self.position(parent);
                    parent = self.father(parent);
                    continue;
                }
            }
            // Avoid an else here so that case 2a above can hit either case
            // 2b, 3, or 4.
            if self.red_p(parent)
                && self.black_p(brother)
                && self.black_p(self.child(brother, ARCHIVE_RB_DIR_LEFT))
                && self.black_p(self.child(brother, ARCHIVE_RB_DIR_RIGHT))
            {
                // We are black, our father is red, our brother and both
                // nephews are black.  Exchange the colors of our father and
                // brother.
                self.mark_black(parent);
                self.mark_red(brother);
                break; // We're done!
            } else {
                // Our brother must be black and have at least one red child.
                if self.black_p(self.child(brother, other)) {
                    // Case 3: our brother is black, our near nephew is red,
                    // and our far nephew is black.  Swap our brother with
                    // our near nephew.  This result in a tree that matches
                    // case 4.
                    self.reparent_nodes(brother, which);
                    brother = self.child(parent, other);
                }
                // Case 4: our brother is black and our far nephew is red.
                // Swap our father and brother locations and change our far
                // nephew to black.
                let far = self.child(brother, other);
                if far == NIL {
                    return; // The tree may be broken.
                }
                self.mark_black(far);
                self.reparent_nodes(parent, other);
                break; // We're done!
            }
        }
    }

    /// Core of `__archive_rb_tree_iterate` for a non-NULL `self`.
    fn iterate_raw(&self, mut self_id: usize, direction: usize) -> usize {
        let other = direction ^ 1;

        // We can't go any further in this direction.  We proceed up in the
        // opposite direction until our parent is in direction we want to go.
        if self.child(self_id, direction) == NIL {
            while self.root != self_id {
                if other == self.position(self_id) {
                    return self.father(self_id);
                }
                self_id = self.father(self_id);
            }
            return NIL;
        }

        // Advance down one in current direction and go down as far as
        // possible in the opposite direction.
        self_id = self.child(self_id, direction);
        while self.child(self_id, other) != NIL {
            self_id = self.child(self_id, other);
        }
        self_id
    }

    /// `__archive_rb_tree_iterate`: `from == None` yields the extreme node in
    /// `direction` (`ARCHIVE_RB_DIR_LEFT` = minimum), otherwise the neighbour
    /// of `from` in `direction`.
    // C: libarchive/archive_rb.c:674
    pub fn iterate(&self, from: Option<NodeId>, direction: usize) -> Option<NodeId> {
        let r = match from {
            None => {
                let mut s = self.root;
                if s == NIL {
                    return None;
                }
                while self.child(s, direction) != NIL {
                    s = self.child(s, direction);
                }
                s
            }
            Some(id) => self.iterate_raw(id.0, direction),
        };
        (r != NIL).then_some(NodeId(r))
    }

    /// ARCHIVE_RB_TREE_MIN
    pub fn min(&self) -> Option<NodeId> {
        self.iterate(None, ARCHIVE_RB_DIR_LEFT)
    }
    /// ARCHIVE_RB_TREE_MAX
    pub fn max(&self) -> Option<NodeId> {
        self.iterate(None, ARCHIVE_RB_DIR_RIGHT)
    }
    /// ARCHIVE_RB_TREE_NEXT
    pub fn next(&self, id: NodeId) -> Option<NodeId> {
        self.iterate(Some(id), ARCHIVE_RB_DIR_RIGHT)
    }
    /// ARCHIVE_RB_TREE_PREV
    pub fn prev(&self, id: NodeId) -> Option<NodeId> {
        self.iterate(Some(id), ARCHIVE_RB_DIR_LEFT)
    }

    /// ARCHIVE_RB_TREE_FOREACH: items in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = (NodeId, &T)> + '_ {
        let mut cur = self.min();
        std::iter::from_fn(move || {
            let id = cur?;
            cur = self.next(id);
            Some((id, self.get(id)))
        })
    }

    /// ARCHIVE_RB_TREE_FOREACH_REVERSE: items in descending order.
    pub fn iter_rev(&self) -> impl Iterator<Item = (NodeId, &T)> + '_ {
        let mut cur = self.max();
        std::iter::from_fn(move || {
            let id = cur?;
            cur = self.prev(id);
            Some((id, self.get(id)))
        })
    }

    /// Pre-order dump `(depth, is_red, id)`; used to compare the tree shape
    /// with the C implementation.
    pub fn structure(&self) -> Vec<(usize, bool, NodeId)> {
        let mut out = Vec::new();
        let mut stack = Vec::new();
        if self.root != NIL {
            stack.push((0usize, self.root));
        }
        while let Some((d, n)) = stack.pop() {
            out.push((d, self.nodes[n].red, NodeId(n)));
            let r = self.nodes[n].ch[1];
            let l = self.nodes[n].ch[0];
            if r != NIL {
                stack.push((d + 1, r));
            }
            if l != NIL {
                stack.push((d + 1, l));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops() -> RbTreeOps<i32, i32> {
        RbTreeOps {
            // positive if first < second
            compare_nodes: |a, b| (*b).cmp(a) as i32,
            compare_key: |n, k| (*k).cmp(n) as i32,
        }
    }

    #[test]
    fn insert_remove_iterate() {
        let mut t = RbTree::new(ops());
        for i in [5, 3, 8, 1, 4, 7, 9, 2, 6, 0] {
            assert!(t.insert_node(i).is_ok());
        }
        assert_eq!(t.insert_node(4), Err(4));
        let v: Vec<i32> = t.iter().map(|(_, x)| *x).collect();
        assert_eq!(v, (0..10).collect::<Vec<_>>());
        let id = t.find_node(&4).unwrap();
        assert_eq!(t.remove_node(id), 4);
        assert!(t.find_node(&4).is_none());
        assert_eq!(*t.get(t.find_node_geq(&4).unwrap()), 5);
        assert_eq!(*t.get(t.find_node_leq(&4).unwrap()), 3);
        let r: Vec<i32> = t.iter_rev().map(|(_, x)| *x).collect();
        assert_eq!(r, vec![9, 8, 7, 6, 5, 3, 2, 1, 0]);
    }
}
