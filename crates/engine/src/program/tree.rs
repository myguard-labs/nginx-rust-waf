// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! All chains of transformations as one tree, so that chains which start alike share the
//! steps, and a value goes through each of them once.

use ahash::AHashMap as HashMap;

use crate::seclang::{Name, Transform};
use crate::transform::Transformation;

/// One node of the tree: the value of node `parent` goes through `transformation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// 0 is the value itself.
    pub parent: u32,
    pub transformation: Transformation,
}

/// `None` for a transformation that the engine does not have.
pub(super) fn transformation(name: Transform) -> Option<Transformation> {
    Transformation::from_name(name.name())
}

#[derive(Debug)]
pub(super) struct Tree {
    steps: Vec<Step>,
    /// Per chain of the rule set, its nodes. Empty for a chain that no rule which runs
    /// has.
    paths: Vec<Box<[u32]>>,
    /// The node of a parent and a step. Only used while the tree grows.
    children: HashMap<(u32, Transformation), u32>,
}

impl Tree {
    pub fn new(chains: usize) -> Self {
        Self {
            steps: Vec::new(),
            paths: vec![Box::default(); chains],
            children: HashMap::new(),
        }
    }

    pub fn add(&mut self, chain: usize, names: &[Transform]) {
        if !self.paths[chain].is_empty() {
            return;
        }
        let mut node = 0;
        let steps = names.iter().filter_map(|&name| transformation(name));
        self.paths[chain] = steps
            .map(|transformation| {
                let parent = node;
                node = *self
                    .children
                    .entry((parent, transformation))
                    .or_insert_with(|| {
                        self.steps.push(Step {
                            parent,
                            transformation,
                        });
                        super::index32(self.steps.len())
                    });
                node
            })
            .collect();
    }

    pub fn finish(mut self) -> Self {
        self.children = HashMap::new();
        self.steps.shrink_to_fit();
        self
    }

    pub fn path(&self, chain: usize) -> &[u32] {
        &self.paths[chain]
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }
}
