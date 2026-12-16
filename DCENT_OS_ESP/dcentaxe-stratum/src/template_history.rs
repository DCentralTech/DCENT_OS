//! Reject previously issued header domains when bounded extranonce cursors are recycled.
//! Filter collisions can postpone work, but cannot authorize a repeated domain.
use crate::work::TemplateBytes;
use sha2::{Digest, Sha256};

const WORDS: usize = 64;
type Bits = [usize; 3];

#[derive(Default)]
pub struct TemplateHistory {
    seen: Filter,
    retired: Filter,
    // Positions counted from the start and end of the complete coinbase.
    // Pin them for the lifetime of this builder, across all subscriptions.
    fixed_ends: Option<(usize, usize)>,
    // Repartitioning identical bytes can otherwise put the very same header
    // under two independent namespace counters before either counter is full.
    splice_shape: Option<[usize; 4]>,
    highest_height: Option<u32>,
    height_unknown: bool,
    minimum_height: Option<u32>,
}

struct Filter([u64; WORDS]);
impl Default for Filter {
    fn default() -> Self {
        Self([0; WORDS])
    }
}

impl Filter {
    fn contains(&self, bits: &Bits, other: Option<&Self>) -> bool {
        bits.iter().all(|&b| {
            let word = self.0[b / 64] | other.map_or(0, |f| f.0[b / 64]);
            word & (1 << (b % 64)) != 0
        })
    }

    fn insert(&mut self, bits: &Bits) {
        for &b in bits {
            self.0[b / 64] |= 1 << (b % 64);
        }
    }
}

fn bits(hash: Sha256) -> Bits {
    let hash = hash.finalize();
    [0, 2, 4].map(|i| usize::from(u16::from_le_bytes([hash[i], hash[i + 1]])) % (64 * WORDS))
}

struct Domain {
    all: Bits,
    unknown_ends: Bits,
    fixed: Option<Bits>,
}

impl Domain {
    fn overlaps(&self, filter: &Filter, other: Option<&Filter>) -> bool {
        match &self.fixed {
            // A shorter historical prefix/suffix might span the extranonce splice.
            // Its full transaction could equal the proposed one.
            Some(fixed) => {
                filter.contains(&self.unknown_ends, other) || filter.contains(fixed, other)
            }
            None => filter.contains(&self.all, other),
        }
    }

    fn record(&self, filter: &mut Filter) {
        filter.insert(&self.all);
        filter.insert(self.fixed.as_ref().unwrap_or(&self.unknown_ends));
    }
}

pub enum Decision {
    Continue,
    Renew,
    Refuse,
}

impl TemplateHistory {
    pub(crate) fn observe(
        &mut self,
        template: &TemplateBytes,
        extranonce1_len: usize,
        extranonce2_len: usize,
        needs_cursor: bool,
        issuing: bool,
    ) -> Decision {
        let mut parent = Sha256::new()
            .chain_update(template.prev_hash)
            .chain_update(template.nbits.to_be_bytes());
        for branch in &template.branches {
            parent.update(branch);
        }
        let (cb1, cb2) = (&template.coinbase1, &template.coinbase2);
        let shape = [cb1.len(), extranonce1_len, extranonce2_len, cb2.len()];
        let new_shape = self.splice_shape.is_some_and(|previous| previous != shape);
        if issuing && self.fixed_ends.is_none() && !(cb1.is_empty() && cb2.is_empty()) {
            self.fixed_ends = Some((cb1.len().min(128), cb2.len().min(128)));
        }
        let fixed = self.fixed_ends.and_then(|(prefix, suffix)| {
            let start = cb1.get(..prefix)?;
            let end = cb2.get(cb2.len().checked_sub(suffix)?..)?;
            Some(bits(
                parent
                    .clone()
                    .chain_update([2])
                    .chain_update(start)
                    .chain_update(end),
            ))
        });
        let domain = Domain {
            all: bits(parent.clone().chain_update([0])),
            unknown_ends: bits(parent.chain_update([1])),
            fixed,
        };
        let height = cb1
            .get(42..46)
            .and_then(|p| (p[0] == 3).then(|| u32::from_le_bytes([p[1], p[2], p[3], 0])));
        if self
            .minimum_height
            .is_some_and(|min| height.is_none_or(|h| h < min))
        {
            return Decision::Refuse;
        }
        let retired = domain.overlaps(&self.retired, None);
        let mut decision = Decision::Continue;
        if needs_cursor || new_shape || retired {
            if !self.height_unknown
                && height.is_some_and(|h| self.highest_height.is_some_and(|max| h > max))
            {
                self.minimum_height = height;
                self.retired = Filter::default();
            } else {
                // Check the union first: combining two partial matches must
                // not produce a retirement that also rejects the proposed job.
                if domain.overlaps(&self.retired, Some(&self.seen)) {
                    return Decision::Refuse;
                }
                for (retired, seen) in self.retired.0.iter_mut().zip(&self.seen.0) {
                    *retired |= *seen;
                }
            }
            self.seen = Filter::default();
            decision = Decision::Renew;
        }
        // A notification can be replaced without emitting work. Only an
        // allocation constrains the layout and high-water mark of this generation.
        if issuing {
            self.height_unknown |= height.is_none();
            self.highest_height = self.highest_height.max(height);
            self.splice_shape = Some(shape);
            domain.record(&mut self.seen);
        }
        decision
    }
}
