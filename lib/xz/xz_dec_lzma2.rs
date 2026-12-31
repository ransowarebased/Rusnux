//! LZMA2 chunks and the LZMA range decoder (Linux `lib/xz/xz_dec_lzma2.c`),
//! written from the LZMA specification. The output buffer is the dictionary.

use super::{Input, Result, XzError};
use alloc::{vec, vec::Vec};

const TOP: u32 = 1 << 24;
const MODEL_BITS: u32 = 11;
const MOVE_BITS: u32 = 5;
const PROB_INIT: u16 = 1 << (MODEL_BITS - 1);
const STATES: usize = 12;
/// States below this one follow a literal.
const LIT_STATES: usize = 7;
const POS_STATES: usize = 16;
const LITERAL_SIZE: usize = 0x300;
const MATCH_MIN: usize = 2;

/// Range decoder over one chunk. Reading past the end yields zeros, which
/// [`RangeDecoder::finish`] reports.
struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let Some(&[0, a, b, c, d]) = data.get(..5) else {
            return Err(XzError::Data);
        };
        Ok(Self {
            data,
            pos: 5,
            range: u32::MAX,
            code: u32::from_be_bytes([a, b, c, d]),
        })
    }

    fn normalize(&mut self) {
        if self.range < TOP {
            let next = self.data.get(self.pos).copied().unwrap_or(0);
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(next);
        }
    }

    fn bit(&mut self, prob: &mut u16) -> usize {
        self.normalize();
        let bound = (self.range >> MODEL_BITS) * u32::from(*prob);
        if self.code < bound {
            self.range = bound;
            *prob += ((1 << MODEL_BITS) - *prob) >> MOVE_BITS;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> MOVE_BITS;
            1
        }
    }

    /// Bit tree, most significant bit first.
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> usize {
        let mut node = 1;
        for _ in 0..bits {
            node = (node << 1) | self.bit(&mut probs[node]);
        }
        node - (1 << bits)
    }

    /// Bit tree, least significant bit first. `probs[base + node]` is the
    /// probability of a node, counting from 1.
    fn reverse_tree(&mut self, probs: &mut [u16], base: usize, bits: u32) -> usize {
        let mut node = 1;
        let mut value = 0;
        for i in 0..bits {
            let bit = self.bit(&mut probs[base + node]);
            node = (node << 1) | bit;
            value |= bit << i;
        }
        value
    }

    /// Bits of even probability.
    fn direct(&mut self, bits: u32) -> usize {
        let mut value = 0;
        for _ in 0..bits {
            self.normalize();
            self.range >>= 1;
            let bit = self.code >= self.range;
            if bit {
                self.code -= self.range;
            }
            value = (value << 1) | usize::from(bit);
        }
        value
    }

    /// A chunk must end exactly where its last symbol does.
    fn finish(mut self) -> Result<()> {
        self.normalize();
        if self.code == 0 && self.pos == self.data.len() {
            Ok(())
        } else {
            Err(XzError::Data)
        }
    }
}

struct LengthCoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; POS_STATES],
    mid: [[u16; 8]; POS_STATES],
    high: [u16; 256],
}

impl LengthCoder {
    const INIT: Self = Self {
        choice: PROB_INIT,
        choice2: PROB_INIT,
        low: [[PROB_INIT; 8]; POS_STATES],
        mid: [[PROB_INIT; 8]; POS_STATES],
        high: [PROB_INIT; 256],
    };

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        MATCH_MIN
            + if rc.bit(&mut self.choice) == 0 {
                rc.tree(&mut self.low[pos_state], 3)
            } else if rc.bit(&mut self.choice2) == 0 {
                8 + rc.tree(&mut self.mid[pos_state], 3)
            } else {
                16 + rc.tree(&mut self.high, 8)
            }
    }
}

struct Model {
    is_match: [[u16; POS_STATES]; STATES],
    is_rep: [u16; STATES],
    is_rep0: [u16; STATES],
    is_rep1: [u16; STATES],
    is_rep2: [u16; STATES],
    is_rep0_long: [[u16; POS_STATES]; STATES],
    dist_slot: [[u16; 64]; 4],
    dist_special: [u16; 115],
    dist_align: [u16; 16],
    match_len: LengthCoder,
    rep_len: LengthCoder,
}

impl Model {
    const INIT: Self = Self {
        is_match: [[PROB_INIT; POS_STATES]; STATES],
        is_rep: [PROB_INIT; STATES],
        is_rep0: [PROB_INIT; STATES],
        is_rep1: [PROB_INIT; STATES],
        is_rep2: [PROB_INIT; STATES],
        is_rep0_long: [[PROB_INIT; POS_STATES]; STATES],
        dist_slot: [[PROB_INIT; 64]; 4],
        dist_special: [PROB_INIT; 115],
        dist_align: [PROB_INIT; 16],
        match_len: LengthCoder::INIT,
        rep_len: LengthCoder::INIT,
    };

    /// Distance of a new match of `len` bytes, minus one.
    fn distance(&mut self, rc: &mut RangeDecoder<'_>, len: usize) -> usize {
        let slot = rc.tree(&mut self.dist_slot[(len - MATCH_MIN).min(3)], 6);
        if slot < 4 {
            return slot;
        }
        // `slot` is below 64, so this is at most 30.
        let bits = (slot >> 1) as u32 - 1;
        let base = (2 | (slot & 1)) << bits;
        if slot < 14 {
            base + rc.reverse_tree(&mut self.dist_special, base - slot, bits)
        } else {
            let middle = rc.direct(bits - 4) << 4;
            base + middle + rc.reverse_tree(&mut self.dist_align, 0, 4)
        }
    }
}

struct Output<'a> {
    buf: &'a mut [u8],
    pos: usize,
    /// Where the last dictionary reset happened.
    dict_start: usize,
}

impl Output<'_> {
    /// Bytes a match may reach back to.
    fn history(&self) -> usize {
        self.pos - self.dict_start
    }

    fn put(&mut self, byte: u8) {
        self.buf[self.pos] = byte;
        self.pos += 1;
    }

    /// The byte `distance + 1` positions back.
    fn back(&self, distance: usize) -> u8 {
        self.buf[self.pos - distance - 1]
    }
}

struct Lzma {
    model: Model,
    literal: Vec<u16>,
    lc: u32,
    literal_pos_mask: usize,
    pos_mask: usize,
    state: usize,
    reps: [usize; 4],
}

impl Lzma {
    fn new(props: u8) -> Result<Self> {
        if props >= 9 * 5 * 5 {
            return Err(XzError::Data);
        }
        let lc = u32::from(props % 9);
        let lp = u32::from(props / 9 % 5);
        let pb = u32::from(props / 45);
        // LZMA2 limits the literal table to sixteen sets.
        if lc + lp > 4 {
            return Err(XzError::Data);
        }
        Ok(Self {
            model: Model::INIT,
            literal: vec![PROB_INIT; LITERAL_SIZE << (lc + lp)],
            lc,
            literal_pos_mask: (1 << lp) - 1,
            pos_mask: (1 << pb) - 1,
            state: 0,
            reps: [0; 4],
        })
    }

    /// Forgets the adaptive state and keeps the properties.
    fn reset(&mut self) {
        self.model = Model::INIT;
        self.literal.fill(PROB_INIT);
        self.state = 0;
        self.reps = [0; 4];
    }

    fn literal(&mut self, rc: &mut RangeDecoder<'_>, out: &mut Output<'_>) -> Result<()> {
        let previous = if out.history() == 0 { 0 } else { out.back(0) };
        let set = ((out.history() & self.literal_pos_mask) << self.lc)
            + (usize::from(previous) >> (8 - self.lc));
        let probs = &mut self.literal[set * LITERAL_SIZE..][..LITERAL_SIZE];
        let mut symbol = 1;
        if self.state >= LIT_STATES {
            // After a match, its next byte predicts this one bit by bit.
            if self.reps[0] >= out.history() {
                return Err(XzError::Data);
            }
            let mut predicted = usize::from(out.back(self.reps[0]));
            while symbol < 0x100 {
                predicted <<= 1;
                let expected = predicted & 0x100;
                let bit = rc.bit(&mut probs[0x100 + expected + symbol]);
                symbol = (symbol << 1) | bit;
                if expected != bit << 8 {
                    break;
                }
            }
        }
        while symbol < 0x100 {
            symbol = (symbol << 1) | rc.bit(&mut probs[symbol]);
        }
        out.put(symbol.to_le_bytes()[0]);
        self.state = match self.state {
            0..=3 => 0,
            4..=9 => self.state - 3,
            _ => self.state - 6,
        };
        Ok(())
    }

    /// Decodes a repeated match and returns its length.
    fn repeated(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        let state = self.state;
        let after_literal = state < LIT_STATES;
        if rc.bit(&mut self.model.is_rep0[state]) == 0 {
            if rc.bit(&mut self.model.is_rep0_long[state][pos_state]) == 0 {
                self.state = if after_literal { 9 } else { 11 };
                return 1;
            }
        } else {
            let used = if rc.bit(&mut self.model.is_rep1[state]) == 0 {
                1
            } else {
                2 + rc.bit(&mut self.model.is_rep2[state])
            };
            // Move the distance in use to the front.
            self.reps[..=used].rotate_right(1);
        }
        self.state = if after_literal { 8 } else { 11 };
        self.model.rep_len.decode(rc, pos_state)
    }

    fn matched(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        self.reps.rotate_right(1);
        self.state = if self.state < LIT_STATES { 7 } else { 10 };
        let len = self.model.match_len.decode(rc, pos_state);
        self.reps[0] = self.model.distance(rc, len);
        len
    }

    /// Decodes one compressed chunk, which fills `out` up to `end`.
    fn chunk(&mut self, data: &[u8], out: &mut Output<'_>, end: usize) -> Result<()> {
        let mut rc = RangeDecoder::new(data)?;
        while out.pos < end {
            let pos_state = out.history() & self.pos_mask;
            if rc.bit(&mut self.model.is_match[self.state][pos_state]) == 0 {
                self.literal(&mut rc, out)?;
                continue;
            }
            let len = if rc.bit(&mut self.model.is_rep[self.state]) == 0 {
                self.matched(&mut rc, pos_state)
            } else {
                self.repeated(&mut rc, pos_state)
            };
            // This also refuses the end marker, which LZMA2 does not use.
            if self.reps[0] >= out.history() || len > end - out.pos {
                return Err(XzError::Data);
            }
            for _ in 0..len {
                out.put(out.back(self.reps[0]));
            }
        }
        rc.finish()
    }
}

fn be16_plus_one(input: &mut Input<'_>) -> Result<usize> {
    let bytes = input.take(2)?;
    Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) + 1)
}

/// Decodes chunks up to the end marker into `dst` and returns their length.
pub(super) fn decode(input: &mut Input<'_>, dst: &mut [u8]) -> Result<usize> {
    let mut out = Output {
        buf: dst,
        pos: 0,
        dict_start: 0,
    };
    // `None` until a chunk brings properties after a dictionary reset.
    let mut lzma: Option<Lzma> = None;
    let mut dictionary = false;
    loop {
        let control = input.byte()?;
        match control {
            0 => return Ok(out.pos),
            1 | 0xe0.. => {
                out.dict_start = out.pos;
                dictionary = true;
                lzma = None;
            }
            3..0x80 => return Err(XzError::Data),
            _ if !dictionary => return Err(XzError::Data),
            _ => {}
        }
        if control < 0x80 {
            let size = be16_plus_one(input)?;
            let data = input.take(size)?;
            out.buf
                .get_mut(out.pos..out.pos + size)
                .ok_or(XzError::OutputFull)?
                .copy_from_slice(data);
            out.pos += size;
            continue;
        }
        let unpacked = (usize::from(control & 0x1f) << 16) + be16_plus_one(input)?;
        let packed = be16_plus_one(input)?;
        if control >= 0xc0 {
            lzma = Some(Lzma::new(input.byte()?)?);
        }
        let decoder = lzma.as_mut().ok_or(XzError::Data)?;
        if (0xa0..0xc0).contains(&control) {
            decoder.reset();
        }
        let end = out.pos + unpacked;
        if end > out.buf.len() {
            return Err(XzError::OutputFull);
        }
        decoder.chunk(input.take(packed)?, &mut out, end)?;
    }
}
