//! Machine words: JSON records serialised in the native word formats of seminal computers.
//!
//! A (fictional) enterprise client demanded "all the bells and whistles of little/big-endian
//! mystery and variable word sizes for VAX / DEC and other seminal machines". The premise is
//! satire; the bit-level work below is meant to be historically accurate. Everything is catalog
//! code `E-4518`.
//!
//! # Machines
//!
//! | id           | machine            | word | integers         | float format(s)                  | text                           |
//! |--------------|--------------------|------|------------------|----------------------------------|--------------------------------|
//! | `pdp1`       | DEC PDP-1          | 18   | ones' complement | none (no FP hardware) -> E-4518  | FIO-DEC concise code, 3/word   |
//! | `pdp8`       | DEC PDP-8          | 12   | two's complement | 3-word Floating-Point System     | trimmed 6-bit ASCII 2/word, or 8-bit ASCII 1/word |
//! | `pdp10`      | DEC PDP-10         | 36   | two's complement | PDP-10 single precision          | 7-bit ASCII 5/word, SIXBIT 6/word |
//! | `pdp11`      | DEC PDP-11         | 16   | two's complement | F_floating, D_floating (FP11)    | RADIX-50 3/word, 7-bit ASCII bytes |
//! | `vax`        | DEC VAX            | 32   | two's complement | F, D, G_floating                 | 7-bit ASCII bytes, RADIX-50    |
//! | `ibm360`     | IBM System/360     | 32   | two's complement | HFP short (E) / long (D), packed decimal | EBCDIC code page 037   |
//! | `cdc6600`    | CDC 6600           | 60   | ones' complement | CDC 60-bit                       | display code (64-char set), 10/word |
//! | `univac1108` | UNIVAC 1108        | 36   | ones' complement | UNIVAC single precision          | Fieldata (1100 series), 6/word |
//! | `x86`        | Intel x86 baseline | 32   | two's complement | IEEE 754 single/double, LE       | UTF-8 bytes                    |
//! | `m68k`       | Motorola 68000     | 32   | two's complement | IEEE 754 single/double, BE       | UTF-8 bytes                    |
//!
//! # Record ("tape image") layout
//!
//! All label integers are big-endian. The label is machine independent so that [`decode`] can
//! read it before it knows which machine wrote the record.
//!
//! ```text
//! magic      8 octets  "MWTAPE01"
//! id_len     u8        length of the machine id
//! id         id_len    machine id in ASCII ("pdp10", "vax", ...)
//! word_bits  u8        word size, cross-checked against the machine
//! order      u8        'N' native, 'B' big, 'L' little, 'P' pdp (middle), 'M' mystery,
//!                      '-' not applicable (word-addressed machines)
//! seed       u32       mystery seed (0 unless order is 'M')
//! nfields    u32       number of directory entries (1 ..= MAX_FIELDS)
//! units      u32       size of the data area in machine units: words for word-addressed
//!                      machines, octets for octet-addressed machines
//! nfields x entry:
//!   path_len u16, path (UTF-8), kind u8, sub u8, param u32, offset u32, count u32
//! data       the data words, packed per machine (see below); must end the record exactly
//! ```
//!
//! Directory `kind`s: `Z` null, `B` boolean (sub = width in bits), `I` integer (sub = width),
//! `F` float (sub = [`FloatFormat`] code), `T` text (sub = [`Charset`] code, param = number of
//! character codes), `P` packed decimal (sub 0 = integer, 1 = float; param = scale),
//! `O` empty object, `A` empty array. `offset`/`count` locate the field in the data area in
//! machine units.
//!
//! **Nesting** is flattened to one directory entry per leaf (and per empty container) in document
//! order. A path is a sequence of segments `.key` or `[index]`; inside keys the characters
//! `.`, `[`, `]` and `\` are escaped with a backslash. The root value has the empty path. So
//! `{"a.b":[1,{"c":null}]}` produces the paths `.a\.b[0]` and `.a\.b[1].c`. Duplicate object keys
//! are rejected (they cannot be reconstructed unambiguously). Nesting depth is limited to
//! [`MAX_DEPTH`].
//!
//! # Packing of non-octet words into octets
//!
//! * PDP-1 (18-bit): **paper tape read-in mode** — each word becomes three 8-channel frames,
//!   most significant six bits first; channel 8 (0x80) is punched on every binary frame and
//!   channel 7 (0x40) is blank, as required by the PDP-1 `rpb` (read paper binary) instruction.
//! * PDP-8 (12-bit): big-endian **bit stream**, two words in three octets.
//! * PDP-10 (36-bit): DEC **core-dump mode** (TOPS-10 9-track): five frames per word; frames 1-4
//!   carry bits 0-31 and the low four bits of frame 5 carry bits 32-35 (high nibble zero).
//! * CDC 6600 (60-bit): big-endian bit stream, two words in fifteen octets.
//! * UNIVAC 1108 (36-bit): big-endian bit stream, two words in nine octets.
//!
//! In a bit stream each word is emitted most significant bit first, words are concatenated, and
//! the final octet is padded with zero bits (which the decoder requires to be zero).
//!
//! # Byte order (octet-addressed machines)
//!
//! Every multi-octet datum (integer, boolean, float, RADIX-50 word) is first formed as a
//! big-endian "logical" value and then laid out in one of three orders:
//!
//! * `big` — as is; `little` — fully reversed;
//! * `pdp` — 16-bit words most significant first, octets swapped within each word. This is the
//!   PDP-11 "NUXI" order of 32-bit integers (0x0A0B0C0D -> `0B 0A 0D 0C`) and exactly the memory
//!   layout of the DEC F/D/G floating formats (VAX F 1.0 = `80 40 00 00`).
//!
//! `None` means *native*, which is mixed on DEC machines: PDP-11 uses `pdp` for everything,
//! VAX uses `little` for integers and `pdp` for floats, IBM 360 and 68000 are `big`, x86 is
//! `little`. An explicit order overrides every multi-octet datum. Single octets, character
//! octets (ASCII, EBCDIC, UTF-8) and packed decimal strings are never permuted.
//!
//! `mystery` is the enterprise-mandated obfuscation: each multi-octet datum gets its own order
//! drawn from {big, little, pdp} by a xorshift32 generator seeded from the label's seed, in
//! directory order. Only the seed is recorded; the decoder replays the generator.
//!
//! Word-addressed machines (12/18/36/60-bit) have no octet order; requesting one is E-4518.
//!
//! # Floating point formats (and sources)
//!
//! * **PDP-8**: DEC PDP-8 Floating-Point System (DEC-08-YQYB-D, ch. 2): three 12-bit words —
//!   a two's complement binary exponent, then a 24-bit two's complement mantissa with the binary
//!   point between bits 0 and 1 of the high word, normalised to 1/2 <= |m| < 1; negative numbers
//!   negate the mantissa only. 1.0 = `0001 2000 0000`, -1 = `0001 6000 0000`,
//!   0.1 = `7775 3146 3146`. Conversion truncates toward zero like the DEC decimal input
//!   routines (the manual gives 12.3456 = `0004 3054 1711`; rounding would end in `1712`).
//! * **PDP-10** single (PDP-10 System Reference Manual): sign, 8-bit excess-128 exponent, 27-bit
//!   fraction 1/2 <= f < 1; negatives are the two's complement of the whole word.
//!   1.0 = `201400000000`, -1.0 = `576400000000`.
//! * **DEC F/D/G** (PDP-11 FP11, VAX Architecture Reference Manual): sign, excess-128 (F, D) or
//!   excess-1024 (G) exponent, fraction 0.1f with hidden bit; 24/56/53 significant bits. Exponent
//!   0 with sign 0 is zero; with sign 1 it is the *reserved operand*. No NaN/Inf: values out of
//!   range are E-4518; underflow is flushed to zero (VAX default with FU clear).
//! * **IBM HFP** (System/360 Principles of Operation): sign, excess-64 power-of-16 exponent, 6
//!   (short) or 14 (long) hex digit fraction. 1.0 = `41100000`, -118.625 = `C276A000`.
//!   Conversion from binary rounds to nearest (so 0.1 = `4019999A`; truncation would give
//!   `40199999`). Underflow -> zero, overflow -> E-4518.
//! * **CDC 6600** (6600 Reference Manual): sign, 11-bit biased exponent (2000 octal bias for
//!   positive, 1777 for negative exponents), 48-bit *integer* coefficient; negatives are the
//!   ones' complement of the whole word. 1.0 = `17204000000000000000`. Exponent 3777 (infinite)
//!   and 1777 (indefinite) are rejected when decoding.
//! * **UNIVAC 1108** single: same field layout as the PDP-10 but negatives are the ones'
//!   complement of the whole word: 1.0 = `201400000000`, -1.0 = `576377777777`.
//! * **IEEE 754** binary32 / binary64 for the baselines.
//!
//! Floats are single precision by default ([`EncodeOptions::float`] selects others); precision
//! loss is expected and the decoder returns what the machine actually stored. Binary
//! conversions round to nearest even. A negative zero is stored as +0 except on IEEE and the
//! ones' complement machines (CDC, UNIVAC), which have a natural -0.
//!
//! # Other conventions
//!
//! * Integers: one word on word machines (overflow is E-4518). Octet machines pick the smallest
//!   fitting width: PDP-11 16/32, VAX 32/64, IBM 360 16/32 then packed decimal (COMP-3, up to 31
//!   digits), x86/68000 32/64. Ones' complement -0 decodes as 0.
//! * Booleans: false is 0. True is all ones on the DEC machines (DEC FORTRAN `.TRUE.` = -1) and
//!   the ones' complement machines (CDC FORTRAN `.TRUE.` = -0; applied to the PDP-1 and UNIVAC by
//!   analogy), 1 on IBM 360 (FORTRAN `LOGICAL*4`) and the baselines (C). Any non-zero word
//!   decodes as true.
//! * Text: upper-case-only character sets (SIXBIT, trimmed ASCII, RADIX-50, display code,
//!   Fieldata) fold lower case to upper case; characters a set cannot represent are E-4518.
//!   Without an explicit charset the first set in the machine's list that represents the
//!   string exactly is used, otherwise the first one that represents it after folding.
//! * IBM 360 `float=packed` stores floats as packed decimal using their shortest decimal form
//!   (scale recorded in the directory), so 19.99 round-trips exactly.
//! * Alignment: IBM 360 aligns binary data on its natural boundary, PDP-11 and 68000 on even
//!   addresses (padding X'00'); VAX and x86 are unaligned.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use crate::broken_json::{emit_standard_json, JsonValue};

/// Catalog code for every error from this module.
pub const ERROR_CODE: &str = "E-4518";
/// Error type shared with the other EsotericBridge codecs.
pub type CodecError = (&'static str, String);

/// Largest record accepted by [`decode`]/[`listing`] or produced by [`encode_json`].
pub const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Largest number of directory entries.
pub const MAX_FIELDS: usize = 65_536;
/// Longest field path in octets.
pub const MAX_PATH_BYTES: usize = 1024;
/// Deepest JSON nesting (path segments).
pub const MAX_DEPTH: usize = 64;
/// Seed used for `mystery` when none is given (the catalog code, naturally).
pub const DEFAULT_MYSTERY_SEED: u32 = 0x4518;

const MAGIC: &[u8; 8] = b"MWTAPE01";

fn err(msg: impl Into<String>) -> CodecError {
    (ERROR_CODE, msg.into())
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

// ============================================================================
// Machines
// ============================================================================

/// A supported machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Machine {
    Pdp1,
    Pdp8,
    Pdp10,
    Pdp11,
    Vax,
    Ibm360,
    Cdc6600,
    Univac1108,
    X86,
    M68k,
}

/// Signed integer representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntRepr {
    TwosComplement,
    OnesComplement,
}

/// How data words become octets in the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordPacking {
    /// PDP-1 read-in mode paper tape: 3 frames per 18-bit word, channel 8 punched.
    PaperTapeReadIn,
    /// Big-endian bit stream, zero padded.
    BitStream,
    /// DEC core-dump mode: 5 frames per 36-bit word.
    CoreDump,
    /// The machine addresses octets; no packing.
    Octets,
}

impl WordPacking {
    /// Number of octets needed for `words` words of `bits` bits (computed in u64).
    pub fn packed_len(self, words: u64, bits: u32) -> u64 {
        match self {
            WordPacking::PaperTapeReadIn => words * 3,
            WordPacking::CoreDump => words * 5,
            WordPacking::BitStream => (words * u64::from(bits)).div_ceil(8),
            WordPacking::Octets => words,
        }
    }

    fn label(self) -> &'static str {
        match self {
            WordPacking::PaperTapeReadIn => "PAPER TAPE READ-IN MODE, 3 FRAMES PER WORD",
            WordPacking::BitStream => "BIG-ENDIAN BIT STREAM",
            WordPacking::CoreDump => "DEC CORE-DUMP MODE, 5 FRAMES PER WORD",
            WordPacking::Octets => "OCTET ADDRESSED",
        }
    }
}

/// Kind of a multi-octet datum, for native byte order resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitKind {
    Int,
    Float,
    Text16,
}

impl Machine {
    /// Every machine, in catalogue order.
    pub const ALL: [Machine; 10] = [
        Machine::Pdp1,
        Machine::Pdp8,
        Machine::Pdp10,
        Machine::Pdp11,
        Machine::Vax,
        Machine::Ibm360,
        Machine::Cdc6600,
        Machine::Univac1108,
        Machine::X86,
        Machine::M68k,
    ];

    /// Parse a machine id (case-insensitive, with a few historical aliases).
    pub fn from_id(id: &str) -> Option<Machine> {
        let id = id.trim().to_ascii_lowercase();
        let m = match id.as_str() {
            "pdp1" | "pdp-1" => Machine::Pdp1,
            "pdp8" | "pdp-8" => Machine::Pdp8,
            "pdp10" | "pdp-10" | "dec10" | "decsystem10" | "decsystem-10" | "pdp6" => {
                Machine::Pdp10
            }
            "pdp11" | "pdp-11" => Machine::Pdp11,
            "vax" | "vax11" | "vax-11" | "vax-11/780" => Machine::Vax,
            "ibm360" | "ibm-360" | "s360" | "s/360" | "system360" => Machine::Ibm360,
            "cdc6600" | "cdc-6600" | "cdc" | "6600" => Machine::Cdc6600,
            "univac1108" | "univac-1108" | "univac" | "1108" => Machine::Univac1108,
            "x86" | "i386" | "intel" => Machine::X86,
            "m68k" | "68k" | "mc68000" | "68000" => Machine::M68k,
            _ => return None,
        };
        Some(m)
    }

    /// Like [`Machine::from_id`] but with an E-4518 error listing the known ids.
    pub fn parse(id: &str) -> Result<Machine, CodecError> {
        Machine::from_id(id).ok_or_else(|| {
            let known: Vec<&str> = Machine::ALL.iter().map(|m| m.id()).collect();
            err(format!(
                "unknown machine '{}'; known machines: {}",
                truncate(id, 40),
                known.join(", ")
            ))
        })
    }

    /// Canonical id.
    pub fn id(self) -> &'static str {
        match self {
            Machine::Pdp1 => "pdp1",
            Machine::Pdp8 => "pdp8",
            Machine::Pdp10 => "pdp10",
            Machine::Pdp11 => "pdp11",
            Machine::Vax => "vax",
            Machine::Ibm360 => "ibm360",
            Machine::Cdc6600 => "cdc6600",
            Machine::Univac1108 => "univac1108",
            Machine::X86 => "x86",
            Machine::M68k => "m68k",
        }
    }

    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            Machine::Pdp1 => "DEC PDP-1",
            Machine::Pdp8 => "DEC PDP-8",
            Machine::Pdp10 => "DEC PDP-10",
            Machine::Pdp11 => "DEC PDP-11",
            Machine::Vax => "DEC VAX",
            Machine::Ibm360 => "IBM SYSTEM/360",
            Machine::Cdc6600 => "CDC 6600",
            Machine::Univac1108 => "UNIVAC 1108",
            Machine::X86 => "INTEL X86",
            Machine::M68k => "MOTOROLA 68000",
        }
    }

    /// Natural word size in bits (the register width for octet machines; 16 on the PDP-11).
    pub fn word_bits(self) -> u32 {
        match self {
            Machine::Pdp1 => 18,
            Machine::Pdp8 => 12,
            Machine::Pdp10 | Machine::Univac1108 => 36,
            Machine::Pdp11 => 16,
            Machine::Cdc6600 => 60,
            Machine::Vax | Machine::Ibm360 | Machine::X86 | Machine::M68k => 32,
        }
    }

    /// One-line description.
    pub fn description(self) -> &'static str {
        match self {
            Machine::Pdp1 => "DEC PDP-1 (1959): 18-bit words, ones' complement, FIO-DEC concise code 3 characters per word, no floating-point hardware; records are read-in mode paper tape",
            Machine::Pdp8 => "DEC PDP-8 (1965): 12-bit words, two's complement, trimmed 6-bit ASCII 2 per word or 8-bit ASCII 1 per word, 3-word Floating-Point System numbers",
            Machine::Pdp10 => "DEC PDP-10 (1966): 36-bit words, two's complement, 7-bit ASCII 5 per word and SIXBIT 6 per word, single-precision float; core-dump mode tape",
            Machine::Pdp11 => "DEC PDP-11 (1970): 16-bit little-endian words, middle-endian 32-bit longs, RADIX-50 text, FP11 F/D floating",
            Machine::Vax => "DEC VAX (1977): little-endian integers, word-swapped F/D/G floating with reserved operands instead of NaN/Inf",
            Machine::Ibm360 => "IBM System/360 (1964): big-endian halfwords and fullwords, hexadecimal floating point, packed decimal, EBCDIC 037",
            Machine::Cdc6600 => "CDC 6600 (1964): 60-bit words, ones' complement, 48-bit-coefficient floating point, display code 10 characters per word",
            Machine::Univac1108 => "UNIVAC 1108 (1964): 36-bit words, ones' complement, Fieldata 6 characters per word, single-precision float",
            Machine::X86 => "Intel x86 baseline: little-endian two's complement and IEEE 754, UTF-8 text",
            Machine::M68k => "Motorola 68000 baseline: big-endian two's complement and IEEE 754, UTF-8 text",
        }
    }

    /// Signed integer representation.
    pub fn int_repr(self) -> IntRepr {
        match self {
            Machine::Pdp1 | Machine::Cdc6600 | Machine::Univac1108 => IntRepr::OnesComplement,
            _ => IntRepr::TwosComplement,
        }
    }

    /// True for machines whose memory is addressed in octets.
    pub fn is_octet_addressed(self) -> bool {
        matches!(
            self,
            Machine::Pdp11 | Machine::Vax | Machine::Ibm360 | Machine::X86 | Machine::M68k
        )
    }

    /// How the record's data words are packed into octets.
    pub fn packing(self) -> WordPacking {
        match self {
            Machine::Pdp1 => WordPacking::PaperTapeReadIn,
            Machine::Pdp10 => WordPacking::CoreDump,
            Machine::Pdp8 | Machine::Cdc6600 | Machine::Univac1108 => WordPacking::BitStream,
            _ => WordPacking::Octets,
        }
    }

    /// Character sets, in order of preference.
    pub fn charsets(self) -> &'static [Charset] {
        match self {
            Machine::Pdp1 => &[Charset::Fiodec],
            Machine::Pdp8 => &[Charset::Pdp8Trimmed, Charset::Pdp8Ascii8in12],
            Machine::Pdp10 => &[Charset::Ascii7x5, Charset::Sixbit],
            Machine::Pdp11 => &[Charset::Rad50, Charset::Ascii8],
            Machine::Vax => &[Charset::Ascii8, Charset::Rad50],
            Machine::Ibm360 => &[Charset::Ebcdic037],
            Machine::Cdc6600 => &[Charset::DisplayCode],
            Machine::Univac1108 => &[Charset::Fieldata],
            Machine::X86 | Machine::M68k => &[Charset::Utf8],
        }
    }

    /// Floating formats, the default (single precision) first. Empty for the PDP-1.
    pub fn float_formats(self) -> &'static [FloatFormat] {
        match self {
            Machine::Pdp1 => &[],
            Machine::Pdp8 => &[FloatFormat::Pdp8Fps],
            Machine::Pdp10 => &[FloatFormat::Pdp10Single],
            Machine::Pdp11 => &[FloatFormat::DecF, FloatFormat::DecD],
            Machine::Vax => &[FloatFormat::DecF, FloatFormat::DecD, FloatFormat::VaxG],
            Machine::Ibm360 => &[FloatFormat::HfpShort, FloatFormat::HfpLong],
            Machine::Cdc6600 => &[FloatFormat::Cdc60],
            Machine::Univac1108 => &[FloatFormat::Univac36],
            Machine::X86 | Machine::M68k => &[FloatFormat::IeeeSingle, FloatFormat::IeeeDouble],
        }
    }

    /// Binary integer widths, smallest first.
    pub fn int_widths(self) -> &'static [u32] {
        match self {
            Machine::Pdp1 => &[18],
            Machine::Pdp8 => &[12],
            Machine::Pdp10 | Machine::Univac1108 => &[36],
            Machine::Cdc6600 => &[60],
            Machine::Pdp11 | Machine::Ibm360 => &[16, 32],
            Machine::Vax | Machine::X86 | Machine::M68k => &[32, 64],
        }
    }

    /// Width of a boolean in bits.
    pub fn bool_bits(self) -> u32 {
        match self {
            Machine::Pdp11 => 16,
            Machine::Vax | Machine::Ibm360 => 32,
            Machine::X86 | Machine::M68k => 8,
            m => m.word_bits(),
        }
    }

    /// The machine's conventional `true` value (see the module docs).
    pub fn bool_true(self) -> u64 {
        match self {
            Machine::Ibm360 | Machine::X86 | Machine::M68k => 1,
            m => mask(m.bool_bits()),
        }
    }

    fn native_order(self, kind: UnitKind) -> ByteOrder {
        match self {
            Machine::Pdp11 => ByteOrder::Pdp,
            Machine::Vax => {
                if kind == UnitKind::Float {
                    ByteOrder::Pdp
                } else {
                    ByteOrder::Little
                }
            }
            Machine::X86 => ByteOrder::Little,
            _ => ByteOrder::Big,
        }
    }

    /// Alignment (octets) of a binary unit of `len` octets.
    fn alignment(self, len: usize) -> usize {
        match self {
            Machine::Ibm360 => len.max(1),
            Machine::Pdp11 | Machine::M68k if len >= 2 => 2,
            _ => 1,
        }
    }

    fn comment(self) -> &'static str {
        match self {
            Machine::Ibm360 | Machine::Cdc6600 | Machine::M68k => "*",
            Machine::Univac1108 => ".",
            _ => ";",
        }
    }

    fn hex_listing(self) -> bool {
        matches!(
            self,
            Machine::Vax | Machine::Ibm360 | Machine::X86 | Machine::M68k
        )
    }
}

// ============================================================================
// Byte order
// ============================================================================

/// Octet order of multi-octet data on octet-addressed machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Big,
    Little,
    /// PDP-11 middle-endian: 16-bit words most significant first, octets swapped in each word.
    Pdp,
    /// Per-datum order drawn from a seeded generator (enterprise-mandated obfuscation).
    Mystery {
        seed: u32,
    },
}

impl ByteOrder {
    /// Parse `big`, `little`, `pdp` (aliases `middle`, `nuxi`), `mystery` or `mystery:<seed>`
    /// (decimal or `0x` hex).
    pub fn from_id(id: &str) -> Option<ByteOrder> {
        let id = id.trim().to_ascii_lowercase();
        match id.as_str() {
            "big" | "be" | "big-endian" | "network" => Some(ByteOrder::Big),
            "little" | "le" | "little-endian" => Some(ByteOrder::Little),
            "pdp" | "middle" | "middle-endian" | "pdp-endian" | "nuxi" => Some(ByteOrder::Pdp),
            "mystery" => Some(ByteOrder::Mystery {
                seed: DEFAULT_MYSTERY_SEED,
            }),
            _ => {
                let seed = id.strip_prefix("mystery:")?;
                let seed = if let Some(hex) = seed.strip_prefix("0x") {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    seed.parse::<u32>().ok()?
                };
                Some(ByteOrder::Mystery { seed })
            }
        }
    }

    /// Like [`ByteOrder::from_id`] with an E-4518 error.
    pub fn parse(id: &str) -> Result<ByteOrder, CodecError> {
        ByteOrder::from_id(id).ok_or_else(|| {
            err(format!(
                "unknown byte order '{}'; use big, little, pdp or mystery[:seed]",
                truncate(id, 40)
            ))
        })
    }

    /// Canonical id (`mystery:<seed>` for the mystery order).
    pub fn id(self) -> String {
        match self {
            ByteOrder::Big => "big".into(),
            ByteOrder::Little => "little".into(),
            ByteOrder::Pdp => "pdp".into(),
            ByteOrder::Mystery { seed } => format!("mystery:{seed}"),
        }
    }

    fn code(self) -> u8 {
        match self {
            ByteOrder::Big => b'B',
            ByteOrder::Little => b'L',
            ByteOrder::Pdp => b'P',
            ByteOrder::Mystery { .. } => b'M',
        }
    }

    fn letter(self) -> char {
        self.code() as char
    }
}

/// Lay out a big-endian logical value in `order`. All three concrete orders are involutions, so
/// the same function also undoes the permutation. `Mystery` uses the first order its seed draws.
pub fn permute_bytes(be: &[u8], order: ByteOrder) -> Vec<u8> {
    match order {
        ByteOrder::Big => be.to_vec(),
        ByteOrder::Little => be.iter().rev().copied().collect(),
        ByteOrder::Pdp => {
            let mut out = be.to_vec();
            for pair in out.as_chunks_mut::<2>().0 {
                pair.swap(0, 1);
            }
            out
        }
        ByteOrder::Mystery { seed } => permute_bytes(be, MysteryRng::new(seed).next_order()),
    }
}

/// The first `n` concrete orders the mystery generator draws for `seed`.
pub fn mystery_orders(seed: u32, n: usize) -> Vec<ByteOrder> {
    let mut rng = MysteryRng::new(seed);
    (0..n).map(|_| rng.next_order()).collect()
}

/// xorshift32 (Marsaglia 2003), seeded deterministically; no clocks, no threads.
struct MysteryRng(u32);

impl MysteryRng {
    fn new(seed: u32) -> Self {
        let s = seed ^ 0xA5A5_5A5A;
        MysteryRng(if s == 0 { 0x1BAD_B002 } else { s })
    }

    fn next_order(&mut self) -> ByteOrder {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        match (x >> 16) % 3 {
            0 => ByteOrder::Big,
            1 => ByteOrder::Little,
            _ => ByteOrder::Pdp,
        }
    }
}

/// Resolves the concrete order of each multi-octet datum, in record order.
struct OrderCtx {
    machine: Machine,
    order: Option<ByteOrder>,
    rng: Option<MysteryRng>,
}

impl OrderCtx {
    fn new(machine: Machine, order: Option<ByteOrder>) -> Self {
        let rng = match order {
            Some(ByteOrder::Mystery { seed }) => Some(MysteryRng::new(seed)),
            _ => None,
        };
        OrderCtx {
            machine,
            order,
            rng,
        }
    }

    fn resolve(&mut self, kind: UnitKind) -> ByteOrder {
        match (&mut self.rng, self.order) {
            (Some(rng), _) => rng.next_order(),
            (None, Some(o)) => o,
            (None, None) => self.machine.native_order(kind),
        }
    }
}

// ============================================================================
// Integers
// ============================================================================

/// Encode `n` as a `bits`-bit word (2..=64) in the given representation; `None` on overflow.
/// Ones' complement never produces negative zero.
pub fn int_to_word(n: i64, bits: u32, repr: IntRepr) -> Option<u64> {
    if !(2..=64).contains(&bits) {
        return None;
    }
    let max = (1i128 << (bits - 1)) - 1;
    let n128 = i128::from(n);
    match repr {
        IntRepr::TwosComplement => {
            if n128 < -max - 1 || n128 > max {
                return None;
            }
            Some((n as u64) & mask(bits))
        }
        IntRepr::OnesComplement => {
            if n128.abs() > max {
                return None;
            }
            if n >= 0 {
                Some(n as u64)
            } else {
                Some(!n.unsigned_abs() & mask(bits))
            }
        }
    }
}

/// Decode a `bits`-bit word. Ones' complement negative zero (all ones) decodes as 0.
pub fn word_to_int(w: u64, bits: u32, repr: IntRepr) -> i64 {
    let bits = bits.clamp(2, 64);
    let w = w & mask(bits);
    let negative = (w >> (bits - 1)) & 1 == 1;
    if !negative {
        return w as i64;
    }
    match repr {
        IntRepr::TwosComplement => (i128::from(w) - (1i128 << bits)) as i64,
        IntRepr::OnesComplement => -((!w & mask(bits)) as i64),
    }
}

/// True if `w` is the ones' complement negative zero.
pub fn is_negative_zero(w: u64, bits: u32, repr: IntRepr) -> bool {
    repr == IntRepr::OnesComplement && bits >= 2 && w & mask(bits) == mask(bits)
}

fn int_range(bits: u32, repr: IntRepr) -> (i128, i128) {
    let max = (1i128 << (bits - 1)) - 1;
    match repr {
        IntRepr::TwosComplement => (-max - 1, max),
        IntRepr::OnesComplement => (-max, max),
    }
}

// ============================================================================
// Bit packing
// ============================================================================

/// Pack `bits`-bit words into a big-endian bit stream; the last octet is zero padded.
pub fn pack_bits(words: &[u64], bits: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((words.len() * bits as usize).div_ceil(8));
    let mut acc: u128 = 0;
    let mut nacc = 0u32;
    for &w in words {
        acc = (acc << bits) | u128::from(w & mask(bits));
        nacc += bits;
        while nacc >= 8 {
            nacc -= 8;
            out.push((acc >> nacc) as u8);
        }
        acc &= (1u128 << nacc) - 1;
    }
    if nacc > 0 {
        out.push((acc << (8 - nacc)) as u8);
    }
    out
}

/// Inverse of [`pack_bits`]: `bytes` must be exactly the packed length of `count` words and the
/// padding bits must be zero.
pub fn unpack_bits(bytes: &[u8], bits: u32, count: usize) -> Result<Vec<u64>, String> {
    if !(1..=64).contains(&bits) {
        return Err(format!("unsupported word size {bits}"));
    }
    let need = WordPacking::BitStream.packed_len(count as u64, bits);
    if bytes.len() as u64 != need {
        return Err(format!(
            "bit stream holds {} octets, {} words of {} bits need {}",
            bytes.len(),
            count,
            bits,
            need
        ));
    }
    let mut out = Vec::with_capacity(count);
    let mut acc: u128 = 0;
    let mut nacc = 0u32;
    let mut it = bytes.iter();
    while out.len() < count {
        while nacc < bits {
            let b = it.next().copied().unwrap_or(0);
            acc = (acc << 8) | u128::from(b);
            nacc += 8;
        }
        nacc -= bits;
        out.push(((acc >> nacc) as u64) & mask(bits));
        acc &= (1u128 << nacc) - 1;
    }
    if acc != 0 {
        return Err("non-zero padding bits after the last word".into());
    }
    Ok(out)
}

/// DEC core-dump mode: five frames per 36-bit word, bits 32-35 in the low nibble of frame 5.
pub fn pack_core_dump(words: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 5);
    for &w in words {
        let w = w & mask(36);
        out.extend_from_slice(&[
            (w >> 28) as u8,
            (w >> 20) as u8,
            (w >> 12) as u8,
            (w >> 4) as u8,
            (w & 0xF) as u8,
        ]);
    }
    out
}

/// Inverse of [`pack_core_dump`]; frame 5's high nibble must be zero.
pub fn unpack_core_dump(bytes: &[u8]) -> Result<Vec<u64>, String> {
    if !bytes.len().is_multiple_of(5) {
        return Err(format!(
            "core-dump tape length {} is not a multiple of 5 frames",
            bytes.len()
        ));
    }
    bytes
        .as_chunks::<5>()
        .0
        .iter()
        .enumerate()
        .map(|(i, f)| {
            if f[4] & 0xF0 != 0 {
                return Err(format!(
                    "frame 5 of word {i} has bits set above the 4-bit field"
                ));
            }
            Ok(f[..4]
                .iter()
                .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
                << 4
                | u64::from(f[4]))
        })
        .collect()
}

/// PDP-1 read-in mode paper tape: three frames per 18-bit word, channel 8 punched.
pub fn pack_paper_tape(words: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 3);
    for &w in words {
        for shift in [12, 6, 0] {
            out.push(0x80 | ((w >> shift) & 0o77) as u8);
        }
    }
    out
}

/// Inverse of [`pack_paper_tape`]; every frame must have channel 8 punched and channel 7 blank.
pub fn unpack_paper_tape(bytes: &[u8]) -> Result<Vec<u64>, String> {
    if !bytes.len().is_multiple_of(3) {
        return Err(format!(
            "paper tape length {} is not a multiple of 3 frames",
            bytes.len()
        ));
    }
    bytes
        .as_chunks::<3>()
        .0
        .iter()
        .enumerate()
        .map(|(i, f)| {
            if f.iter().any(|&b| b & 0xC0 != 0x80) {
                return Err(format!(
                    "word {i}: binary frames need channel 8 punched and channel 7 blank"
                ));
            }
            Ok(f.iter()
                .fold(0u64, |acc, &b| (acc << 6) | u64::from(b & 0o77)))
        })
        .collect()
}

fn pack_words(machine: Machine, words: &[u64]) -> Vec<u8> {
    match machine.packing() {
        WordPacking::PaperTapeReadIn => pack_paper_tape(words),
        WordPacking::CoreDump => pack_core_dump(words),
        _ => pack_bits(words, machine.word_bits()),
    }
}

fn unpack_words(machine: Machine, bytes: &[u8], count: usize) -> Result<Vec<u64>, String> {
    match machine.packing() {
        WordPacking::PaperTapeReadIn => unpack_paper_tape(bytes),
        WordPacking::CoreDump => unpack_core_dump(bytes),
        _ => unpack_bits(bytes, machine.word_bits(), count),
    }
}

// ============================================================================
// Character sets
// ============================================================================

/// A machine character set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// PDP-1 FIO-DEC concise code (6-bit, case via shift codes 72/74), 3 per 18-bit word.
    Fiodec,
    /// PDP-8 trimmed ASCII (ASCII & 077, `TEXT` pseudo-op), 2 per 12-bit word.
    Pdp8Trimmed,
    /// PDP-8 8-bit ASCII with the mark (0200) bit set, 1 per 12-bit word.
    Pdp8Ascii8in12,
    /// PDP-10 7-bit ASCII, 5 per 36-bit word, bit 35 zero.
    Ascii7x5,
    /// DEC SIXBIT (ASCII - 040), 6 per 36-bit word.
    Sixbit,
    /// DEC RADIX-50, 3 per 16-bit word.
    Rad50,
    /// 7-bit ASCII, one per octet.
    Ascii8,
    /// EBCDIC code page 037.
    Ebcdic037,
    /// CDC display code, 64-character set, 10 per 60-bit word.
    DisplayCode,
    /// UNIVAC 1100 series Fieldata, 6 per 36-bit word.
    Fieldata,
    /// UTF-8 octets.
    Utf8,
}

impl Charset {
    const ALL: [Charset; 11] = [
        Charset::Fiodec,
        Charset::Pdp8Trimmed,
        Charset::Pdp8Ascii8in12,
        Charset::Ascii7x5,
        Charset::Sixbit,
        Charset::Rad50,
        Charset::Ascii8,
        Charset::Ebcdic037,
        Charset::DisplayCode,
        Charset::Fieldata,
        Charset::Utf8,
    ];

    /// Canonical id.
    pub fn id(self) -> &'static str {
        match self {
            Charset::Fiodec => "fiodec",
            Charset::Pdp8Trimmed => "trimmed-ascii",
            Charset::Pdp8Ascii8in12 => "ascii8in12",
            Charset::Ascii7x5 => "ascii7",
            Charset::Sixbit => "sixbit",
            Charset::Rad50 => "rad50",
            Charset::Ascii8 => "ascii",
            Charset::Ebcdic037 => "ebcdic037",
            Charset::DisplayCode => "display-code",
            Charset::Fieldata => "fieldata",
            Charset::Utf8 => "utf8",
        }
    }

    /// Parse an id (a few aliases accepted).
    pub fn from_id(id: &str) -> Option<Charset> {
        let id = id.trim().to_ascii_lowercase();
        let alias = match id.as_str() {
            "fio-dec" | "concise" => Some(Charset::Fiodec),
            "trimmed" | "sixbit8" | "pdp8-sixbit" => Some(Charset::Pdp8Trimmed),
            "ascii7x5" | "asciz" => Some(Charset::Ascii7x5),
            "radix50" | "radix-50" => Some(Charset::Rad50),
            "ebcdic" | "cp037" => Some(Charset::Ebcdic037),
            "display" | "displaycode" => Some(Charset::DisplayCode),
            "utf-8" => Some(Charset::Utf8),
            _ => None,
        };
        alias.or_else(|| Charset::ALL.into_iter().find(|c| c.id() == id))
    }

    fn code(self) -> u8 {
        Charset::ALL.iter().position(|&c| c == self).unwrap_or(0) as u8 + 1
    }

    fn from_code(code: u8) -> Option<Charset> {
        Charset::ALL.get(usize::from(code).checked_sub(1)?).copied()
    }

    /// True for sets without lower case (lower case is folded when encoding).
    pub fn upper_only(self) -> bool {
        matches!(
            self,
            Charset::Pdp8Trimmed
                | Charset::Sixbit
                | Charset::Rad50
                | Charset::DisplayCode
                | Charset::Fieldata
        )
    }

    /// (bits per code, codes per word, pad code) for sets packed into machine words.
    fn word_layout(self) -> Option<(u32, usize, u16)> {
        match self {
            Charset::Fiodec => Some((6, 3, 0)),
            Charset::Pdp8Trimmed => Some((6, 2, 0)),
            Charset::Pdp8Ascii8in12 => Some((12, 1, 0)),
            Charset::Ascii7x5 => Some((7, 5, 0)),
            Charset::Sixbit => Some((6, 6, 0)),
            Charset::DisplayCode => Some((6, 10, 0o55)),
            Charset::Fieldata => Some((6, 6, 0o05)),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Charset::Fiodec => "FIO-DEC",
            Charset::Pdp8Trimmed => "TRIMMED ASCII",
            Charset::Pdp8Ascii8in12 => "ASCII 8/12",
            Charset::Ascii7x5 => "ASCII 7/36",
            Charset::Sixbit => "SIXBIT",
            Charset::Rad50 => "RADIX-50",
            Charset::Ascii8 => "ASCII",
            Charset::Ebcdic037 => "EBCDIC 037",
            Charset::DisplayCode => "DISPLAY CODE",
            Charset::Fieldata => "FIELDATA",
            Charset::Utf8 => "UTF-8",
        }
    }

    /// Encode a string into character codes. With `fold`, lower case is folded for upper-only
    /// sets. Returns the first character that cannot be represented as the error.
    pub fn encode(self, s: &str, fold: bool) -> Result<Vec<u16>, char> {
        if self == Charset::Fiodec {
            return fiodec_encode(s).map(|v| v.into_iter().map(u16::from).collect());
        }
        if self == Charset::Utf8 {
            return Ok(s.bytes().map(u16::from).collect());
        }
        s.chars()
            .map(|c| {
                let c2 = if fold && self.upper_only() {
                    c.to_ascii_uppercase()
                } else {
                    c
                };
                let code = match self {
                    Charset::Pdp8Trimmed => pdp8_trimmed_from_char(c2).map(u16::from),
                    Charset::Pdp8Ascii8in12 => c2.is_ascii().then_some(0o200 | c2 as u16),
                    Charset::Ascii7x5 | Charset::Ascii8 => c2.is_ascii().then_some(c2 as u16),
                    Charset::Sixbit => sixbit_from_char(c2).map(u16::from),
                    Charset::Rad50 => rad50_from_char(c2),
                    Charset::Ebcdic037 => ebcdic037_from_char(c2).map(u16::from),
                    Charset::DisplayCode => display_code_from_char(c2).map(u16::from),
                    Charset::Fieldata => fieldata_from_char(c2).map(u16::from),
                    Charset::Fiodec | Charset::Utf8 => None,
                };
                code.ok_or(c)
            })
            .collect()
    }

    /// Decode character codes back into a string.
    pub fn decode(self, codes: &[u16]) -> Result<String, String> {
        match self {
            Charset::Fiodec => {
                let bytes: Vec<u8> = codes.iter().map(|&c| (c & 0o77) as u8).collect();
                fiodec_decode(&bytes)
            }
            Charset::Utf8 => {
                let bytes: Vec<u8> = codes.iter().map(|&c| c as u8).collect();
                String::from_utf8(bytes).map_err(|_| "invalid UTF-8 in text field".to_string())
            }
            _ => codes
                .iter()
                .map(|&code| {
                    let ch = match self {
                        Charset::Pdp8Trimmed => Some(pdp8_trimmed_to_char((code & 0o77) as u8)),
                        Charset::Pdp8Ascii8in12 => (code & 0o7600 == 0o200 || code < 0o200)
                            .then_some((code & 0o177) as u8 as char),
                        Charset::Ascii7x5 => Some((code & 0o177) as u8 as char),
                        Charset::Ascii8 => (code < 0x80).then_some(code as u8 as char),
                        Charset::Sixbit => Some(sixbit_to_char((code & 0o77) as u8)),
                        Charset::Rad50 => rad50_to_char(code),
                        Charset::Ebcdic037 => ebcdic037_to_char(code as u8),
                        Charset::DisplayCode => Some(display_code_to_char((code & 0o77) as u8)),
                        Charset::Fieldata => Some(fieldata_to_char((code & 0o77) as u8)),
                        Charset::Fiodec | Charset::Utf8 => None,
                    };
                    ch.ok_or_else(|| {
                        format!(
                            "code {:o} (octal) is not a {} character",
                            code,
                            self.label()
                        )
                    })
                })
                .collect(),
        }
    }
}

/// DEC SIXBIT: ASCII 040-0137 minus 040 ('A' = 041).
pub fn sixbit_from_char(c: char) -> Option<u8> {
    let b = u32::from(c);
    (0x20..=0x5F).contains(&b).then(|| (b - 0x20) as u8)
}

/// SIXBIT code (low six bits) to character.
pub fn sixbit_to_char(code: u8) -> char {
    char::from((code & 0o77) + 0x20)
}

/// PDP-8 trimmed ASCII (`TEXT` pseudo-op): ASCII 040-0137 AND 077 ('A' = 01, ' ' = 040).
pub fn pdp8_trimmed_from_char(c: char) -> Option<u8> {
    let b = u32::from(c);
    (0x20..=0x5F).contains(&b).then_some((b & 0o77) as u8)
}

/// Trimmed ASCII code to character (codes below 040 are 0100-0137).
pub fn pdp8_trimmed_to_char(code: u8) -> char {
    let code = code & 0o77;
    char::from(if code < 0o40 { code + 0o100 } else { code })
}

const RAD50_CHARS: &[u8; 40] = b" ABCDEFGHIJKLMNOPQRSTUVWXYZ$.%0123456789";

/// RADIX-50 character code (0-39). Code 29 (035) is undefined in PAL-11R; it is '%' here, as in
/// several later DEC variants.
pub fn rad50_from_char(c: char) -> Option<u16> {
    RAD50_CHARS
        .iter()
        .position(|&b| char::from(b) == c)
        .map(|p| p as u16)
}

/// RADIX-50 code (0-39) to character.
pub fn rad50_to_char(code: u16) -> Option<char> {
    RAD50_CHARS.get(usize::from(code)).map(|&b| char::from(b))
}

/// Pack a string into RADIX-50 words: ((c1*050)+c2)*050+c3, padded with spaces.
pub fn rad50_encode(s: &str) -> Result<Vec<u16>, char> {
    let codes = Charset::Rad50.encode(s, true)?;
    Ok(rad50_pack(&codes))
}

fn rad50_pack(codes: &[u16]) -> Vec<u16> {
    codes
        .chunks(3)
        .map(|ch| {
            let c = |i: usize| ch.get(i).copied().unwrap_or(0);
            (c(0) * 40 + c(1)) * 40 + c(2)
        })
        .collect()
}

/// Unpack RADIX-50 words (3 characters each; words above 63999 are invalid).
pub fn rad50_decode(words: &[u16]) -> Result<String, String> {
    let codes = rad50_unpack(words)?;
    Charset::Rad50.decode(&codes)
}

fn rad50_unpack(words: &[u16]) -> Result<Vec<u16>, String> {
    let mut codes = Vec::with_capacity(words.len() * 3);
    for &w in words {
        if w >= 40 * 40 * 40 {
            return Err(format!("{w:o} (octal) is not a valid RADIX-50 word"));
        }
        codes.extend_from_slice(&[w / 1600, (w / 40) % 40, w % 40]);
    }
    Ok(codes)
}

// FIO-DEC concise code (PDP-1 Handbook, "FIO-DEC and Concise Codes" table): (code, lower, upper).
// The non-spacing characters (040 middle dot / underline, 056 vertical / overstrike) are not
// mapped. '(' / '[' = 057 follows the BCD pattern of ')' / ']' = 055 but was not legible in the
// transcription consulted.
const FIODEC: &[(u8, char, char)] = &[
    (0o01, '1', '"'),
    (0o02, '2', '\''),
    (0o03, '3', '~'),
    (0o04, '4', '⊃'),
    (0o05, '5', '∨'),
    (0o06, '6', '∧'),
    (0o07, '7', '<'),
    (0o10, '8', '>'),
    (0o11, '9', '↑'),
    (0o20, '0', '→'),
    (0o21, '/', '?'),
    (0o22, 's', 'S'),
    (0o23, 't', 'T'),
    (0o24, 'u', 'U'),
    (0o25, 'v', 'V'),
    (0o26, 'w', 'W'),
    (0o27, 'x', 'X'),
    (0o30, 'y', 'Y'),
    (0o31, 'z', 'Z'),
    (0o33, ',', '='),
    (0o41, 'j', 'J'),
    (0o42, 'k', 'K'),
    (0o43, 'l', 'L'),
    (0o44, 'm', 'M'),
    (0o45, 'n', 'N'),
    (0o46, 'o', 'O'),
    (0o47, 'p', 'P'),
    (0o50, 'q', 'Q'),
    (0o51, 'r', 'R'),
    (0o54, '-', '+'),
    (0o55, ')', ']'),
    (0o57, '(', '['),
    (0o61, 'a', 'A'),
    (0o62, 'b', 'B'),
    (0o63, 'c', 'C'),
    (0o64, 'd', 'D'),
    (0o65, 'e', 'E'),
    (0o66, 'f', 'F'),
    (0o67, 'g', 'G'),
    (0o70, 'h', 'H'),
    (0o71, 'i', 'I'),
    (0o73, '.', '×'),
];
const FIODEC_SPACE: u8 = 0o00;
const FIODEC_TAB: u8 = 0o36;
const FIODEC_CR: u8 = 0o77;
const FIODEC_BACKSPACE: u8 = 0o75;
const FIODEC_LOWER_CASE: u8 = 0o72;
const FIODEC_UPPER_CASE: u8 = 0o74;

/// Encode text in FIO-DEC concise code. The Flexowriter starts in lower case; upper-case
/// characters are preceded by the Upper Case shift (74) and followed, when lower case is needed
/// again, by Lower Case (72). Space, tab, carriage return (`\n`) and backspace are case-neutral.
pub fn fiodec_encode(s: &str) -> Result<Vec<u8>, char> {
    let mut out = Vec::with_capacity(s.len());
    let mut upper = false;
    for c in s.chars() {
        let neutral = match c {
            ' ' => Some(FIODEC_SPACE),
            '\t' => Some(FIODEC_TAB),
            '\n' => Some(FIODEC_CR),
            '\u{8}' => Some(FIODEC_BACKSPACE),
            _ => None,
        };
        if let Some(code) = neutral {
            out.push(code);
            continue;
        }
        let (code, want_upper) = FIODEC
            .iter()
            .find_map(|&(code, lo, up)| {
                if c == lo {
                    Some((code, false))
                } else if c == up {
                    Some((code, true))
                } else {
                    None
                }
            })
            .ok_or(c)?;
        if want_upper != upper {
            out.push(if want_upper {
                FIODEC_UPPER_CASE
            } else {
                FIODEC_LOWER_CASE
            });
            upper = want_upper;
        }
        out.push(code);
    }
    Ok(out)
}

/// Decode FIO-DEC concise code, starting in lower case. Red/black ribbon shifts (35/34) are
/// non-printing and skipped.
pub fn fiodec_decode(codes: &[u8]) -> Result<String, String> {
    let mut out = String::with_capacity(codes.len());
    let mut upper = false;
    for &code in codes {
        match code {
            FIODEC_SPACE => out.push(' '),
            FIODEC_TAB => out.push('\t'),
            FIODEC_CR => out.push('\n'),
            FIODEC_BACKSPACE => out.push('\u{8}'),
            FIODEC_LOWER_CASE => upper = false,
            FIODEC_UPPER_CASE => upper = true,
            0o34 | 0o35 => {}
            _ => {
                let &(_, lo, up) = FIODEC
                    .iter()
                    .find(|e| e.0 == code)
                    .ok_or_else(|| format!("{code:02o} (octal) is not a FIO-DEC character"))?;
                out.push(if upper { up } else { lo });
            }
        }
    }
    Ok(out)
}

// CDC display code, 64-character set, ASCII graphics (CDC graphics accepted when encoding).
const DISPLAY_PUNCT: &[(u8, char, char)] = &[
    (0o00, ':', ':'),
    (0o45, '+', '+'),
    (0o46, '-', '-'),
    (0o47, '*', '*'),
    (0o50, '/', '/'),
    (0o51, '(', '('),
    (0o52, ')', ')'),
    (0o53, '$', '$'),
    (0o54, '=', '='),
    (0o55, ' ', ' '),
    (0o56, ',', ','),
    (0o57, '.', '.'),
    (0o60, '#', '≡'),
    (0o61, '[', '['),
    (0o62, ']', ']'),
    (0o63, '%', '%'),
    (0o64, '"', '≠'),
    (0o65, '_', '→'),
    (0o66, '!', '∨'),
    (0o67, '&', '∧'),
    (0o70, '\'', '↑'),
    (0o71, '?', '↓'),
    (0o72, '<', '<'),
    (0o73, '>', '>'),
    (0o74, '@', '≤'),
    (0o75, '\\', '≥'),
    (0o76, '^', '¬'),
    (0o77, ';', ';'),
];

/// CDC display code (64-character set): A = 01, 0 = 033, space = 055, ':' = 00.
pub fn display_code_from_char(c: char) -> Option<u8> {
    match c {
        'A'..='Z' => Some(c as u8 - b'A' + 0o01),
        '0'..='9' => Some(c as u8 - b'0' + 0o33),
        _ => DISPLAY_PUNCT
            .iter()
            .find(|&&(_, a, g)| c == a || c == g)
            .map(|e| e.0),
    }
}

/// Display code to its ASCII graphic.
pub fn display_code_to_char(code: u8) -> char {
    let code = code & 0o77;
    match code {
        0o01..=0o32 => char::from(b'A' + code - 0o01),
        0o33..=0o44 => char::from(b'0' + code - 0o33),
        _ => DISPLAY_PUNCT
            .iter()
            .find(|e| e.0 == code)
            .map_or('?', |e| e.1),
    }
}

// UNIVAC 1100 series Fieldata (Walker, "UNIVAC 1100 Series FIELDATA Code"). Walker notes that on
// the 1107/1108 themselves code 03 was line feed, 04 carriage return and 057 a stop sign; this
// table uses the later Exec 8 graphics (#, Δ, \) so that every code has a printable character.
const FIELDATA: [char; 64] = [
    '@', '[', ']', '#', 'Δ', ' ', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', //
    'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', //
    ')', '-', '+', '<', '=', '>', '&', '$', '*', '(', '%', ':', '?', '!', ',', '\\', //
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '\'', ';', '/', '.', '⌑', '≠',
];

/// Fieldata code: A = 06, space = 05, 0 = 060.
pub fn fieldata_from_char(c: char) -> Option<u8> {
    FIELDATA.iter().position(|&f| f == c).map(|p| p as u8)
}

/// Fieldata code to character.
pub fn fieldata_to_char(code: u8) -> char {
    FIELDATA[usize::from(code & 0o77)]
}

// IBM code page 037, printable ASCII plus tab/LF/CR and the two non-ASCII CP037 graphics on
// the ASCII-heritage positions (cent sign, not sign).
const EBCDIC037: &[(char, u8)] = &[
    ('\t', 0x05),
    ('\n', 0x25),
    ('\r', 0x0D),
    (' ', 0x40),
    ('¢', 0x4A),
    ('.', 0x4B),
    ('<', 0x4C),
    ('(', 0x4D),
    ('+', 0x4E),
    ('|', 0x4F),
    ('&', 0x50),
    ('!', 0x5A),
    ('$', 0x5B),
    ('*', 0x5C),
    (')', 0x5D),
    (';', 0x5E),
    ('¬', 0x5F),
    ('-', 0x60),
    ('/', 0x61),
    (',', 0x6B),
    ('%', 0x6C),
    ('_', 0x6D),
    ('>', 0x6E),
    ('?', 0x6F),
    ('`', 0x79),
    (':', 0x7A),
    ('#', 0x7B),
    ('@', 0x7C),
    ('\'', 0x7D),
    ('=', 0x7E),
    ('"', 0x7F),
    ('~', 0xA1),
    ('^', 0xB0),
    ('[', 0xBA),
    (']', 0xBB),
    ('{', 0xC0),
    ('}', 0xD0),
    ('\\', 0xE0),
];

/// EBCDIC (CP037) code for a character.
pub fn ebcdic037_from_char(c: char) -> Option<u8> {
    match c {
        'a'..='i' => Some(0x81 + (c as u8 - b'a')),
        'j'..='r' => Some(0x91 + (c as u8 - b'j')),
        's'..='z' => Some(0xA2 + (c as u8 - b's')),
        'A'..='I' => Some(0xC1 + (c as u8 - b'A')),
        'J'..='R' => Some(0xD1 + (c as u8 - b'J')),
        'S'..='Z' => Some(0xE2 + (c as u8 - b'S')),
        '0'..='9' => Some(0xF0 + (c as u8 - b'0')),
        _ => EBCDIC037.iter().find(|e| e.0 == c).map(|e| e.1),
    }
}

/// Character for an EBCDIC (CP037) code, if it is in the supported repertoire.
pub fn ebcdic037_to_char(e: u8) -> Option<char> {
    let letter = |base: u8, from: u8| char::from(base + (e - from));
    match e {
        0x81..=0x89 => Some(letter(b'a', 0x81)),
        0x91..=0x99 => Some(letter(b'j', 0x91)),
        0xA2..=0xA9 => Some(letter(b's', 0xA2)),
        0xC1..=0xC9 => Some(letter(b'A', 0xC1)),
        0xD1..=0xD9 => Some(letter(b'J', 0xD1)),
        0xE2..=0xE9 => Some(letter(b'S', 0xE2)),
        0xF0..=0xF9 => Some(letter(b'0', 0xF0)),
        _ => EBCDIC037.iter().find(|x| x.1 == e).map(|x| x.0),
    }
}

// ============================================================================
// Packed decimal (IBM 360 / COBOL COMP-3)
// ============================================================================

/// Pack ASCII decimal digits (at most 31) with sign nibble C (+) or D (-); a leading zero digit
/// is added when needed so the field is a whole number of octets.
pub fn packed_decimal_encode(digits: &str, negative: bool) -> Result<Vec<u8>, String> {
    if digits.is_empty() || digits.len() > 31 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "packed decimal needs 1 to 31 digits, got '{}'",
            truncate(digits, 40)
        ));
    }
    let mut nibbles: Vec<u8> = Vec::with_capacity(32);
    if digits.len().is_multiple_of(2) {
        nibbles.push(0);
    }
    nibbles.extend(digits.bytes().map(|b| b - b'0'));
    nibbles.push(if negative { 0xD } else { 0xC });
    Ok(nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

/// Unpack packed decimal into (digits, negative). Sign nibbles A, C, E, F are positive and B, D
/// negative (System/360 Principles of Operation).
pub fn packed_decimal_decode(bytes: &[u8]) -> Result<(String, bool), String> {
    let Some((&last, head)) = bytes.split_last() else {
        return Err("empty packed decimal field".into());
    };
    let mut digits = String::with_capacity(bytes.len() * 2);
    for &b in head {
        for n in [b >> 4, b & 0xF] {
            if n > 9 {
                return Err(format!("invalid packed decimal digit {n:X}"));
            }
            digits.push(char::from(b'0' + n));
        }
    }
    if last >> 4 > 9 {
        return Err(format!("invalid packed decimal digit {:X}", last >> 4));
    }
    digits.push(char::from(b'0' + (last >> 4)));
    let negative = match last & 0xF {
        0xA | 0xC | 0xE | 0xF => false,
        0xB | 0xD => true,
        n => return Err(format!("invalid packed decimal sign nibble {n:X}")),
    };
    Ok((digits, negative))
}

/// Shortest decimal form of a finite float as (digits without leading zeros, scale, negative).
fn float_to_decimal(v: f64) -> Option<(String, u32, bool)> {
    if !v.is_finite() {
        return None;
    }
    let text = format!("{}", v.abs());
    let (int_part, frac) = text.split_once('.').unwrap_or((&text, ""));
    let all = format!("{int_part}{frac}");
    let trimmed = all.trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0" } else { trimmed };
    if digits.len() > 31 || frac.len() > 31 {
        return None;
    }
    Some((digits.to_string(), frac.len() as u32, v.is_sign_negative()))
}

fn decimal_to_float(digits: &str, scale: u32, negative: bool) -> Result<f64, String> {
    let scale = scale as usize;
    let padded = if digits.len() <= scale {
        format!("{}{}", "0".repeat(scale + 1 - digits.len()), digits)
    } else {
        digits.to_string()
    };
    let (i, f) = padded.split_at(padded.len() - scale);
    let text = format!("{}{}.{}0", if negative { "-" } else { "" }, i, f);
    text.parse::<f64>()
        .map_err(|_| format!("packed decimal {text} is not a number"))
}

// ============================================================================
// Floating point
// ============================================================================

/// A machine floating-point format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatFormat {
    /// PDP-8 Floating-Point System, 3 x 12-bit words.
    Pdp8Fps,
    /// PDP-10 single precision, 36 bits.
    Pdp10Single,
    /// DEC F_floating (PDP-11 FP11 / VAX), 32 bits.
    DecF,
    /// DEC D_floating (PDP-11 FP11 / VAX), 64 bits.
    DecD,
    /// VAX G_floating, 64 bits.
    VaxG,
    /// IBM hexadecimal floating point, short (E format), 32 bits.
    HfpShort,
    /// IBM hexadecimal floating point, long (D format), 64 bits.
    HfpLong,
    /// CDC 6600 single precision, 60 bits.
    Cdc60,
    /// UNIVAC 1108 single precision, 36 bits.
    Univac36,
    /// IEEE 754 binary32.
    IeeeSingle,
    /// IEEE 754 binary64.
    IeeeDouble,
}

/// How JSON floats are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatChoice {
    Binary(FloatFormat),
    /// IBM 360 packed decimal, using the shortest decimal form of the value.
    PackedDecimal,
}

impl FloatChoice {
    /// Parse a per-request float option for `machine`: `single`, `double`, a format id
    /// (`f`, `d`, `g`, `e`/`short`, `long`, `hfp-short`, ...), or `packed` (IBM 360).
    /// For IBM, `d` means the long (D-format) HFP.
    pub fn parse(machine: Machine, id: &str) -> Result<FloatChoice, CodecError> {
        let id = id.trim().to_ascii_lowercase();
        let formats = machine.float_formats();
        let pick = |f: FloatFormat| {
            if formats.contains(&f) {
                Ok(FloatChoice::Binary(f))
            } else {
                Err(err(format!(
                    "float format '{}' is not available on the {}",
                    f.id(),
                    machine.name()
                )))
            }
        };
        if formats.is_empty() {
            return Err(err(format!(
                "the {} has no floating-point hardware",
                machine.name()
            )));
        }
        match id.as_str() {
            "single" | "s" => Ok(FloatChoice::Binary(formats[0])),
            "double" => formats
                .get(1)
                .map(|&f| FloatChoice::Binary(f))
                .ok_or_else(|| {
                    err(format!(
                        "no double precision format is implemented for the {}",
                        machine.name()
                    ))
                }),
            "packed" | "comp-3" | "decimal" if machine == Machine::Ibm360 => {
                Ok(FloatChoice::PackedDecimal)
            }
            "e" | "short" if machine == Machine::Ibm360 => pick(FloatFormat::HfpShort),
            "d" | "long" if machine == Machine::Ibm360 => pick(FloatFormat::HfpLong),
            "f" | "f_floating" => pick(FloatFormat::DecF),
            "d" | "d_floating" => pick(FloatFormat::DecD),
            "g" | "g_floating" => pick(FloatFormat::VaxG),
            other => match FloatFormat::ALL.iter().find(|f| f.id() == other) {
                Some(&f) => pick(f),
                None => Err(err(format!(
                    "unknown float format '{}'",
                    truncate(other, 40)
                ))),
            },
        }
    }
}

// Rounding helpers ------------------------------------------------------------

/// Shift right with round-half-even.
fn rshift_round(x: u128, s: u32) -> u128 {
    if s == 0 {
        return x;
    }
    if s > 127 {
        return 0;
    }
    let q = x >> s;
    let rem = x & ((1u128 << s) - 1);
    let half = 1u128 << (s - 1);
    if rem > half || (rem == half && q & 1 == 1) {
        q + 1
    } else {
        q
    }
}

/// |v| = m * 2^(b-53) with 2^52 <= m < 2^53, i.e. |v| = 0.1xxx * 2^b. `None` for zero.
fn decompose(v: f64) -> Option<(u64, i32)> {
    let bits = v.abs().to_bits();
    let exp = (bits >> 52) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if exp == 0 {
        if frac == 0 {
            return None;
        }
        let shift = frac.leading_zeros() - 11;
        Some((frac << shift, -1021 - shift as i32))
    } else {
        Some(((1u64 << 52) | frac, exp - 1022))
    }
}

/// Round to a `bits`-bit mantissa: |v| ~= m * 2^(b-bits) with 2^(bits-1) <= m < 2^bits.
fn round_mantissa(m: u64, b: i32, bits: u32) -> (u128, i32) {
    let m = u128::from(m);
    if bits >= 53 {
        (m << (bits - 53), b)
    } else {
        let r = rshift_round(m, 53 - bits);
        if r >> bits != 0 {
            (r >> 1, b + 1)
        } else {
            (r, b)
        }
    }
}

/// m * 2^k, exactly when representable.
fn ldexp(m: u128, k: i32) -> f64 {
    let pow2 = |k: i32| f64::from_bits(((k + 1023) as u64) << 52);
    let mut x = m as f64;
    let mut k = k;
    while k > 1000 {
        x *= pow2(1000);
        k -= 1000;
        if x.is_infinite() {
            return x;
        }
    }
    while k < -1000 {
        x *= pow2(-1000);
        k += 1000;
        if x == 0.0 {
            return x;
        }
    }
    x * pow2(k)
}

fn sext(v: u128, bits: u32) -> i128 {
    let v = v & ((1u128 << bits) - 1);
    if (v >> (bits - 1)) & 1 == 1 {
        v as i128 - (1i128 << bits)
    } else {
        v as i128
    }
}

impl FloatFormat {
    const ALL: [FloatFormat; 11] = [
        FloatFormat::Pdp8Fps,
        FloatFormat::Pdp10Single,
        FloatFormat::DecF,
        FloatFormat::DecD,
        FloatFormat::VaxG,
        FloatFormat::HfpShort,
        FloatFormat::HfpLong,
        FloatFormat::Cdc60,
        FloatFormat::Univac36,
        FloatFormat::IeeeSingle,
        FloatFormat::IeeeDouble,
    ];

    /// Canonical id.
    pub fn id(self) -> &'static str {
        match self {
            FloatFormat::Pdp8Fps => "pdp8-fps",
            FloatFormat::Pdp10Single => "pdp10-single",
            FloatFormat::DecF => "f_floating",
            FloatFormat::DecD => "d_floating",
            FloatFormat::VaxG => "g_floating",
            FloatFormat::HfpShort => "hfp-short",
            FloatFormat::HfpLong => "hfp-long",
            FloatFormat::Cdc60 => "cdc60",
            FloatFormat::Univac36 => "univac-single",
            FloatFormat::IeeeSingle => "ieee-single",
            FloatFormat::IeeeDouble => "ieee-double",
        }
    }

    fn label(self) -> &'static str {
        match self {
            FloatFormat::Pdp8Fps => "FPS 3-WORD FLOAT",
            FloatFormat::Pdp10Single => "PDP-10 SINGLE FLOAT",
            FloatFormat::DecF => "F_FLOATING",
            FloatFormat::DecD => "D_FLOATING",
            FloatFormat::VaxG => "G_FLOATING",
            FloatFormat::HfpShort => "HFP SHORT (E)",
            FloatFormat::HfpLong => "HFP LONG (D)",
            FloatFormat::Cdc60 => "CDC 60-BIT FLOAT",
            FloatFormat::Univac36 => "UNIVAC SINGLE FLOAT",
            FloatFormat::IeeeSingle => "IEEE SINGLE",
            FloatFormat::IeeeDouble => "IEEE DOUBLE",
        }
    }

    fn code(self) -> u8 {
        FloatFormat::ALL
            .iter()
            .position(|&f| f == self)
            .unwrap_or(0) as u8
            + 1
    }

    fn from_code(code: u8) -> Option<FloatFormat> {
        FloatFormat::ALL
            .get(usize::from(code).checked_sub(1)?)
            .copied()
    }

    /// Total width in bits.
    pub fn bits(self) -> u32 {
        match self {
            FloatFormat::Pdp8Fps | FloatFormat::Pdp10Single | FloatFormat::Univac36 => 36,
            FloatFormat::DecF | FloatFormat::HfpShort | FloatFormat::IeeeSingle => 32,
            FloatFormat::DecD
            | FloatFormat::VaxG
            | FloatFormat::HfpLong
            | FloatFormat::IeeeDouble => 64,
            FloatFormat::Cdc60 => 60,
        }
    }

    /// Encode a finite f64 as the format's bit pattern (right-aligned, logical big-endian order:
    /// for DEC formats the first 16-bit word is the most significant).
    pub fn encode(self, v: f64) -> Result<u128, String> {
        if !v.is_finite() {
            return Err(format!("{v} has no {} representation", self.label()));
        }
        let neg = v.is_sign_negative();
        let overflow = |max: &str| {
            Err(format!(
                "{v} is outside the {} range (|x| < {max}); the machine would raise a reserved operand / overflow",
                self.label()
            ))
        };
        match self {
            FloatFormat::IeeeSingle => {
                let f = v as f32;
                if f.is_infinite() {
                    return overflow("3.4e38");
                }
                Ok(u128::from(f.to_bits()))
            }
            FloatFormat::IeeeDouble => Ok(u128::from(v.to_bits())),
            FloatFormat::DecF | FloatFormat::DecD | FloatFormat::VaxG => {
                let (ebits, fbits, bias, max) = match self {
                    FloatFormat::DecF => (8, 23, 128, "1.7e38"),
                    FloatFormat::DecD => (8, 55, 128, "1.7e38"),
                    _ => (11, 52, 1024, "8.9e307"),
                };
                let Some((m53, b)) = decompose(v) else {
                    return Ok(0);
                };
                let (m, b) = round_mantissa(m53, b, fbits + 1);
                let e = b + bias;
                if e >= 1 << ebits {
                    return overflow(max);
                }
                if e <= 0 {
                    return Ok(0);
                }
                let total = 1 + ebits + fbits;
                Ok((u128::from(neg) << (total - 1))
                    | ((e as u128) << fbits)
                    | (m & ((1u128 << fbits) - 1)))
            }
            FloatFormat::HfpShort | FloatFormat::HfpLong => {
                let fbits: i32 = if self == FloatFormat::HfpShort {
                    24
                } else {
                    56
                };
                let Some((m53, b)) = decompose(v) else {
                    return Ok(0);
                };
                let mut x = (b + 3).div_euclid(4);
                let shift = b - 53 + fbits - 4 * x;
                let mut f = if shift >= 0 {
                    u128::from(m53) << shift
                } else {
                    rshift_round(u128::from(m53), (-shift) as u32)
                };
                if f >> fbits != 0 {
                    f >>= 4;
                    x += 1;
                }
                let ef = x + 64;
                if ef > 127 {
                    return overflow("7.2e75");
                }
                if ef < 0 {
                    return Ok(0);
                }
                Ok((u128::from(neg) << (fbits + 7)) | ((ef as u128) << fbits) | f)
            }
            FloatFormat::Pdp10Single | FloatFormat::Univac36 => {
                let Some((m53, b)) = decompose(v) else {
                    return Ok(if neg && self == FloatFormat::Univac36 {
                        u128::from(mask(36))
                    } else {
                        0
                    });
                };
                let (m, b) = round_mantissa(m53, b, 27);
                let e = b + 128;
                if e > 255 {
                    return overflow("1.7e38");
                }
                if e < 0 {
                    return Ok(0);
                }
                let w = ((e as u128) << 27) | m;
                let full = 1u128 << 36;
                Ok(match (neg, self) {
                    (false, _) => w,
                    (true, FloatFormat::Pdp10Single) => (full - w) & (full - 1),
                    (true, _) => !w & (full - 1),
                })
            }
            FloatFormat::Cdc60 => {
                let all = (1u128 << 60) - 1;
                let Some((m53, b)) = decompose(v) else {
                    return Ok(if neg { all } else { 0 });
                };
                let (c, b) = round_mantissa(m53, b, 48);
                let e = b - 48;
                let field = if e >= 0 {
                    if e > 0o1776 {
                        return overflow("1.2e322");
                    }
                    0o2000 + e
                } else {
                    if e < -0o1776 {
                        return Ok(0);
                    }
                    0o1777 + e
                };
                let w = ((field as u128) << 48) | c;
                Ok(if neg { !w & all } else { w })
            }
            FloatFormat::Pdp8Fps => {
                let Some((m53, b)) = decompose(v) else {
                    return Ok(0);
                };
                // The DEC conversion routines truncate (12.3456 = 0004 3054 1711 in the manual).
                let m = u128::from(m53 >> 30);
                let e = b;
                let m = if neg { -(m as i128) } else { m as i128 };
                if !(-2048..=2047).contains(&e) {
                    return overflow("2^2047");
                }
                Ok((((e as u128) & 0o7777) << 24) | ((m as u128) & 0xFF_FFFF))
            }
        }
    }

    /// Decode a bit pattern produced by [`FloatFormat::encode`] (or by the machine). Values
    /// beyond the binary64 range (possible for PDP-8 and CDC exponents) are an error.
    pub fn decode(self, bits: u128) -> Result<f64, String> {
        let v = self.decode_raw(bits)?;
        if v.is_finite() {
            Ok(v)
        } else {
            Err(format!(
                "{} value exceeds the binary64 range of JSON numbers",
                self.label()
            ))
        }
    }

    fn decode_raw(self, bits: u128) -> Result<f64, String> {
        let bits = bits & ((1u128 << self.bits()) - 1);
        match self {
            FloatFormat::IeeeSingle => {
                let f = f32::from_bits(bits as u32);
                if f.is_finite() {
                    Ok(f64::from(f))
                } else {
                    Err("IEEE infinity/NaN has no JSON representation".into())
                }
            }
            FloatFormat::IeeeDouble => {
                let f = f64::from_bits(bits as u64);
                if f.is_finite() {
                    Ok(f)
                } else {
                    Err("IEEE infinity/NaN has no JSON representation".into())
                }
            }
            FloatFormat::DecF | FloatFormat::DecD | FloatFormat::VaxG => {
                let (ebits, fbits, bias) = match self {
                    FloatFormat::DecF => (8, 23, 128),
                    FloatFormat::DecD => (8, 55, 128),
                    _ => (11, 52, 1024),
                };
                let total = 1 + ebits + fbits;
                let neg = (bits >> (total - 1)) & 1 == 1;
                let e = ((bits >> fbits) & ((1 << ebits) - 1)) as i32;
                if e == 0 {
                    return if neg {
                        Err(format!(
                            "{} reserved operand (sign 1, exponent 0)",
                            self.label()
                        ))
                    } else {
                        Ok(0.0)
                    };
                }
                let m = (1u128 << fbits) | (bits & ((1u128 << fbits) - 1));
                let v = ldexp(m, e - bias - (fbits + 1));
                Ok(if neg { -v } else { v })
            }
            FloatFormat::HfpShort | FloatFormat::HfpLong => {
                let fbits: u32 = if self == FloatFormat::HfpShort {
                    24
                } else {
                    56
                };
                let neg = (bits >> (fbits + 7)) & 1 == 1;
                let ef = ((bits >> fbits) & 0x7F) as i32;
                let f = bits & ((1u128 << fbits) - 1);
                let v = ldexp(f, 4 * (ef - 64) - fbits as i32);
                Ok(if neg { -v } else { v })
            }
            FloatFormat::Pdp10Single | FloatFormat::Univac36 => {
                let full = 1u128 << 36;
                let neg = (bits >> 35) & 1 == 1;
                let mag = match (neg, self) {
                    (false, _) => bits,
                    (true, FloatFormat::Pdp10Single) => full - bits,
                    (true, _) => !bits & (full - 1),
                };
                let e = (mag >> 27) as i32;
                let f = mag & ((1u128 << 27) - 1);
                let v = ldexp(f, e - 128 - 27);
                Ok(if neg { -v } else { v })
            }
            FloatFormat::Cdc60 => {
                let all = (1u128 << 60) - 1;
                let neg = (bits >> 59) & 1 == 1;
                let mag = if neg { !bits & all } else { bits };
                let field = (mag >> 48) as i32;
                if field == 0o3777 {
                    return Err("CDC infinite operand (exponent 3777)".into());
                }
                if field == 0o1777 {
                    return Err("CDC indefinite operand (exponent 1777)".into());
                }
                let e = if field >= 0o2000 {
                    field - 0o2000
                } else {
                    field - 0o1777
                };
                let v = ldexp(mag & ((1u128 << 48) - 1), e);
                Ok(if neg { -v } else { v })
            }
            FloatFormat::Pdp8Fps => {
                let e = sext(bits >> 24, 12) as i32;
                let m = sext(bits, 24);
                let v = ldexp(m.unsigned_abs(), e - 23);
                Ok(if m < 0 { -v } else { v })
            }
        }
    }
}

// ============================================================================
// JSON flattening and directory
// ============================================================================

const KIND_NULL: u8 = b'Z';
const KIND_BOOL: u8 = b'B';
const KIND_INT: u8 = b'I';
const KIND_FLOAT: u8 = b'F';
const KIND_TEXT: u8 = b'T';
const KIND_PACKED: u8 = b'P';
const KIND_EMPTY_OBJECT: u8 = b'O';
const KIND_EMPTY_ARRAY: u8 = b'A';

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Field {
    path: String,
    kind: u8,
    sub: u8,
    param: u32,
    offset: u32,
    count: u32,
}

fn escape_key(key: &str, out: &mut String) {
    for c in key.chars() {
        if matches!(c, '.' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
}

fn flatten<'a>(
    val: &'a JsonValue,
    path: &mut String,
    depth: usize,
    out: &mut Vec<(String, &'a JsonValue)>,
) -> Result<(), CodecError> {
    if depth > MAX_DEPTH {
        return Err(err(format!(
            "nesting deeper than {MAX_DEPTH} levels does not fit a tape label"
        )));
    }
    if out.len() > MAX_FIELDS {
        return Err(err(format!("more than {MAX_FIELDS} fields")));
    }
    match val {
        JsonValue::Object(entries) if !entries.is_empty() => {
            let mut seen = HashSet::with_capacity(entries.len());
            for (k, v) in entries {
                if !seen.insert(k.as_str()) {
                    return Err(err(format!(
                        "duplicate key '{}' at {}",
                        truncate(k, 40),
                        display_path(path)
                    )));
                }
                let len = path.len();
                path.push('.');
                escape_key(k, path);
                flatten(v, path, depth + 1, out)?;
                path.truncate(len);
            }
        }
        JsonValue::Array(items) if !items.is_empty() => {
            for (i, v) in items.iter().enumerate() {
                let len = path.len();
                let _ = write!(path, "[{i}]");
                flatten(v, path, depth + 1, out)?;
                path.truncate(len);
            }
        }
        _ => {
            if path.len() > MAX_PATH_BYTES {
                return Err(err(format!(
                    "field path longer than {MAX_PATH_BYTES} octets"
                )));
            }
            out.push((path.clone(), val));
        }
    }
    Ok(())
}

fn display_path(path: &str) -> String {
    format!("${path}")
}

#[derive(Debug)]
enum Seg {
    Key(String),
    Index(usize),
}

fn parse_path(p: &str) -> Result<Vec<Seg>, String> {
    let mut segs = Vec::new();
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        if segs.len() >= MAX_DEPTH {
            return Err(format!("path deeper than {MAX_DEPTH} levels"));
        }
        match c {
            '.' => {
                let mut key = String::new();
                while let Some(&n) = chars.peek() {
                    if n == '.' || n == '[' {
                        break;
                    }
                    chars.next();
                    if n == '\\' {
                        key.push(chars.next().ok_or("dangling escape in path")?);
                    } else if n == ']' {
                        return Err("unescaped ']' in path".into());
                    } else {
                        key.push(n);
                    }
                }
                segs.push(Seg::Key(key));
            }
            '[' => {
                let mut digits = String::new();
                loop {
                    match chars.next() {
                        Some(']') => break,
                        Some(d) if d.is_ascii_digit() && digits.len() < 9 => digits.push(d),
                        _ => return Err("bad array index in path".into()),
                    }
                }
                segs.push(Seg::Index(
                    digits.parse().map_err(|_| "bad array index in path")?,
                ));
            }
            _ => return Err("path segment must start with '.' or '['".into()),
        }
    }
    Ok(segs)
}

enum Node {
    Unset,
    Leaf(JsonValue),
    Obj(Vec<(String, Node)>, HashMap<String, usize>),
    Arr(Vec<Node>),
}

fn insert(node: &mut Node, segs: &[Seg], leaf: JsonValue) -> Result<(), String> {
    let Some((first, rest)) = segs.split_first() else {
        return if matches!(node, Node::Unset) {
            *node = Node::Leaf(leaf);
            Ok(())
        } else {
            Err("two directory entries describe the same field".into())
        };
    };
    match first {
        Seg::Key(k) => {
            if matches!(node, Node::Unset) {
                *node = Node::Obj(Vec::new(), HashMap::new());
            }
            let Node::Obj(entries, index) = node else {
                return Err("directory mixes an object with another type".into());
            };
            let at = match index.get(k) {
                Some(&i) if rest.is_empty() => {
                    let _ = i;
                    return Err(format!("duplicate key '{}'", truncate(k, 40)));
                }
                Some(&i) => i,
                None => {
                    entries.push((k.clone(), Node::Unset));
                    index.insert(k.clone(), entries.len() - 1);
                    entries.len() - 1
                }
            };
            insert(&mut entries[at].1, rest, leaf)
        }
        Seg::Index(i) => {
            if matches!(node, Node::Unset) {
                *node = Node::Arr(Vec::new());
            }
            let Node::Arr(items) = node else {
                return Err("directory mixes an array with another type".into());
            };
            if *i == items.len() {
                items.push(Node::Unset);
            } else if *i > items.len() {
                return Err(format!("array index {i} skips elements"));
            }
            insert(&mut items[*i], rest, leaf)
        }
    }
}

fn node_to_json(node: Node) -> JsonValue {
    match node {
        Node::Unset => JsonValue::Null,
        Node::Leaf(v) => v,
        Node::Obj(entries, _) => JsonValue::Object(
            entries
                .into_iter()
                .map(|(k, n)| (k, node_to_json(n)))
                .collect(),
        ),
        Node::Arr(items) => JsonValue::Array(items.into_iter().map(node_to_json).collect()),
    }
}

// ============================================================================
// Encoding
// ============================================================================

/// Per-request options for [`encode_json_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Byte order for octet-addressed machines; `None` = native.
    pub order: Option<ByteOrder>,
    /// Character set; `None` = automatic (see module docs).
    pub charset: Option<Charset>,
    /// Float format; `None` = the machine's single precision.
    pub float: Option<FloatChoice>,
}

/// Accumulates the data area.
struct Writer {
    machine: Machine,
    ctx: OrderCtx,
    words: Vec<u64>,
    bytes: Vec<u8>,
}

impl Writer {
    fn offset(&self) -> usize {
        if self.machine.is_octet_addressed() {
            self.bytes.len()
        } else {
            self.words.len()
        }
    }

    fn check_size(&self) -> Result<(), CodecError> {
        let octets = if self.machine.is_octet_addressed() {
            self.bytes.len() as u64
        } else {
            self.machine
                .packing()
                .packed_len(self.words.len() as u64, self.machine.word_bits())
        };
        if octets > MAX_RECORD_BYTES as u64 {
            return Err(err(format!(
                "record exceeds {MAX_RECORD_BYTES} octets; no tape is that long"
            )));
        }
        Ok(())
    }

    fn align(&mut self, len: usize) {
        let a = self.machine.alignment(len);
        while !self.bytes.len().is_multiple_of(a) {
            self.bytes.push(0);
        }
    }

    /// Append a big-endian logical datum; returns the order used (if it was multi-octet).
    fn put_unit(&mut self, be: &[u8], kind: UnitKind) -> Option<ByteOrder> {
        if be.len() < 2 {
            self.bytes.extend_from_slice(be);
            return None;
        }
        let o = self.ctx.resolve(kind);
        self.bytes.extend_from_slice(&permute_bytes(be, o));
        Some(o)
    }
}

fn be_bytes(v: u128, len: usize) -> Vec<u8> {
    let all = v.to_be_bytes();
    all[16 - len.min(16)..].to_vec()
}

/// Encode a JSON value for `machine` with the machine's native byte order (`None`) or the given
/// one. See the module docs for the record layout.
pub fn encode_json(
    val: &JsonValue,
    machine: Machine,
    order: Option<ByteOrder>,
) -> Result<Vec<u8>, CodecError> {
    encode_json_with(
        val,
        machine,
        &EncodeOptions {
            order,
            ..EncodeOptions::default()
        },
    )
}

/// [`encode_json`] with explicit charset and float options.
pub fn encode_json_with(
    val: &JsonValue,
    machine: Machine,
    opts: &EncodeOptions,
) -> Result<Vec<u8>, CodecError> {
    if opts.order.is_some() && !machine.is_octet_addressed() {
        return Err(err(format!(
            "the {} is word-addressed ({}-bit words); octet order does not apply (its tape packing is {})",
            machine.name(),
            machine.word_bits(),
            machine.packing().label().to_ascii_lowercase()
        )));
    }
    if let Some(cs) = opts.charset {
        if !machine.charsets().contains(&cs) {
            return Err(err(format!(
                "character set '{}' is not available on the {}",
                cs.id(),
                machine.name()
            )));
        }
    }
    if let Some(FloatChoice::Binary(f)) = opts.float {
        if !machine.float_formats().contains(&f) {
            return Err(err(format!(
                "float format '{}' is not available on the {}",
                f.id(),
                machine.name()
            )));
        }
    }
    if opts.float == Some(FloatChoice::PackedDecimal) && machine != Machine::Ibm360 {
        return Err(err("packed decimal floats are an IBM 360 feature"));
    }

    let mut leaves = Vec::new();
    flatten(val, &mut String::new(), 0, &mut leaves)?;
    if leaves.len() > MAX_FIELDS {
        return Err(err(format!("more than {MAX_FIELDS} fields")));
    }

    let mut w = Writer {
        machine,
        ctx: OrderCtx::new(machine, opts.order),
        words: Vec::new(),
        bytes: Vec::new(),
    };
    let mut fields = Vec::with_capacity(leaves.len());
    for (path, v) in leaves {
        let field = encode_leaf(&mut w, path, v, opts)?;
        fields.push(field);
        w.check_size()?;
    }

    let units = w.offset();
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(machine.id().len() as u8);
    out.extend_from_slice(machine.id().as_bytes());
    out.push(machine.word_bits() as u8);
    let (order_code, seed) = match opts.order {
        _ if !machine.is_octet_addressed() => (b'-', 0),
        None => (b'N', 0),
        Some(ByteOrder::Mystery { seed }) => (b'M', seed),
        Some(o) => (o.code(), 0),
    };
    out.push(order_code);
    out.extend_from_slice(&seed.to_be_bytes());
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    out.extend_from_slice(&(units as u32).to_be_bytes());
    for f in &fields {
        out.extend_from_slice(&(f.path.len() as u16).to_be_bytes());
        out.extend_from_slice(f.path.as_bytes());
        out.extend_from_slice(&[f.kind, f.sub]);
        out.extend_from_slice(&f.param.to_be_bytes());
        out.extend_from_slice(&f.offset.to_be_bytes());
        out.extend_from_slice(&f.count.to_be_bytes());
    }
    if machine.is_octet_addressed() {
        out.extend_from_slice(&w.bytes);
    } else {
        out.extend_from_slice(&pack_words(machine, &w.words));
    }
    if out.len() > MAX_RECORD_BYTES {
        return Err(err(format!(
            "record exceeds {MAX_RECORD_BYTES} octets; no tape is that long"
        )));
    }
    Ok(out)
}

fn encode_leaf(
    w: &mut Writer,
    path: String,
    v: &JsonValue,
    opts: &EncodeOptions,
) -> Result<Field, CodecError> {
    let machine = w.machine;
    let octet = machine.is_octet_addressed();
    let mut field = Field {
        path,
        kind: KIND_NULL,
        sub: 0,
        param: 0,
        offset: w.offset() as u32,
        count: 0,
    };
    let where_ = display_path(&field.path);
    match v {
        JsonValue::Null => {}
        JsonValue::Object(_) => field.kind = KIND_EMPTY_OBJECT,
        JsonValue::Array(_) => field.kind = KIND_EMPTY_ARRAY,
        JsonValue::Bool(b) => {
            field.kind = KIND_BOOL;
            let bits = machine.bool_bits();
            field.sub = bits as u8;
            let word = if *b { machine.bool_true() } else { 0 };
            if octet {
                let len = (bits / 8) as usize;
                w.align(len);
                field.offset = w.offset() as u32;
                w.put_unit(&be_bytes(u128::from(word), len), UnitKind::Int);
                field.count = len as u32;
            } else {
                w.words.push(word);
                field.count = 1;
            }
        }
        JsonValue::Int(n) => {
            let repr = machine.int_repr();
            let width = machine
                .int_widths()
                .iter()
                .copied()
                .find(|&bits| int_to_word(*n, bits, repr).is_some());
            match width {
                Some(bits) => {
                    field.kind = KIND_INT;
                    field.sub = bits as u8;
                    let word = int_to_word(*n, bits, repr).unwrap_or(0);
                    if octet {
                        let len = (bits / 8) as usize;
                        w.align(len);
                        field.offset = w.offset() as u32;
                        w.put_unit(&be_bytes(u128::from(word), len), UnitKind::Int);
                        field.count = len as u32;
                    } else {
                        w.words.push(word);
                        field.count = 1;
                    }
                }
                None if machine == Machine::Ibm360 => {
                    let packed = packed_decimal_encode(&n.unsigned_abs().to_string(), *n < 0)
                        .map_err(err)?;
                    field.kind = KIND_PACKED;
                    field.count = packed.len() as u32;
                    w.bytes.extend_from_slice(&packed);
                }
                None => {
                    let bits = *machine.int_widths().last().unwrap_or(&machine.word_bits());
                    let (lo, hi) = int_range(bits, repr);
                    return Err(err(format!(
                        "integer {n} at {where_} does not fit a {bits}-bit {} {} word (range {lo}..{hi})",
                        if repr == IntRepr::OnesComplement {
                            "ones' complement"
                        } else {
                            "two's complement"
                        },
                        machine.name()
                    )));
                }
            }
        }
        JsonValue::Float(f) => {
            let choice = match opts.float {
                Some(c) => c,
                None => match machine.float_formats().first() {
                    Some(&f) => FloatChoice::Binary(f),
                    None => {
                        return Err(err(format!(
                            "float {f} at {where_}: the {} has no floating-point hardware; send integers (fixed point) instead",
                            machine.name()
                        )))
                    }
                },
            };
            match choice {
                FloatChoice::PackedDecimal => {
                    let (digits, scale, neg) = float_to_decimal(*f).ok_or_else(|| {
                        err(format!(
                            "float {f} at {where_} needs more than 31 packed decimal digits"
                        ))
                    })?;
                    let packed = packed_decimal_encode(&digits, neg).map_err(err)?;
                    field.kind = KIND_PACKED;
                    field.sub = 1;
                    field.param = scale;
                    field.count = packed.len() as u32;
                    w.bytes.extend_from_slice(&packed);
                }
                FloatChoice::Binary(fmt) => {
                    let bits = fmt
                        .encode(*f)
                        .map_err(|e| err(format!("{e} (at {where_})")))?;
                    field.kind = KIND_FLOAT;
                    field.sub = fmt.code();
                    if octet {
                        let len = (fmt.bits() / 8) as usize;
                        w.align(len);
                        field.offset = w.offset() as u32;
                        w.put_unit(&be_bytes(bits, len), UnitKind::Float);
                        field.count = len as u32;
                    } else {
                        let wb = machine.word_bits();
                        let n = fmt.bits() / wb;
                        for i in (0..n).rev() {
                            w.words.push(((bits >> (i * wb)) as u64) & mask(wb));
                        }
                        field.count = n;
                    }
                }
            }
        }
        JsonValue::String(s) => {
            let (cs, codes) = choose_charset(machine, opts.charset, s).map_err(|c| {
                err(format!(
                    "character {:?} (U+{:04X}) at {where_} cannot be represented in {} on the {}",
                    c,
                    u32::from(c),
                    machine
                        .charsets()
                        .iter()
                        .map(|c| c.label())
                        .collect::<Vec<_>>()
                        .join(" or "),
                    machine.name()
                ))
            })?;
            field.kind = KIND_TEXT;
            field.sub = cs.code();
            field.param = codes.len() as u32;
            if let Some((bpc, per, pad)) = cs.word_layout() {
                let wb = machine.word_bits();
                for chunk in codes.chunks(per) {
                    let mut word = 0u64;
                    for i in 0..per {
                        let code = chunk.get(i).copied().unwrap_or(pad);
                        word |= u64::from(code) << (wb - (i as u32 + 1) * bpc);
                    }
                    w.words.push(word);
                }
                field.count = codes.len().div_ceil(per) as u32;
            } else if cs == Charset::Rad50 {
                w.align(2);
                field.offset = w.offset() as u32;
                for word in rad50_pack(&codes) {
                    w.put_unit(&word.to_be_bytes(), UnitKind::Text16);
                }
                field.count = (codes.len().div_ceil(3) * 2) as u32;
            } else {
                w.bytes.extend(codes.iter().map(|&c| c as u8));
                field.count = codes.len() as u32;
            }
        }
    }
    Ok(field)
}

fn choose_charset(
    machine: Machine,
    explicit: Option<Charset>,
    s: &str,
) -> Result<(Charset, Vec<u16>), char> {
    if let Some(cs) = explicit {
        return cs.encode(s, true).map(|codes| (cs, codes));
    }
    let sets = machine.charsets();
    for &cs in sets {
        if let Ok(codes) = cs.encode(s, false) {
            return Ok((cs, codes));
        }
    }
    let mut last = None;
    for &cs in sets {
        match cs.encode(s, true) {
            Ok(codes) => return Ok((cs, codes)),
            Err(c) => last = Some(c),
        }
    }
    Err(last.unwrap_or('?'))
}

// ============================================================================
// Decoding
// ============================================================================

struct Record {
    machine: Machine,
    order: Option<ByteOrder>,
    fields: Vec<Field>,
    words: Vec<u64>,
    bytes: Vec<u8>,
    units: usize,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| {
                err(format!(
                    "truncated record: label ends at octet {}",
                    self.pos
                ))
            })?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CodecError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn bad_label(msg: impl std::fmt::Display) -> CodecError {
    err(format!("bad label: {msg}"))
}

fn parse_record(bytes: &[u8]) -> Result<Record, CodecError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(err(format!(
            "record of {} octets exceeds the {MAX_RECORD_BYTES}-octet limit",
            bytes.len()
        )));
    }
    let mut c = Cursor {
        data: bytes,
        pos: 0,
    };
    if c.take(MAGIC.len())? != MAGIC {
        return Err(bad_label(
            "missing MWTAPE01 magic; not a machine-word record",
        ));
    }
    let id_len = usize::from(c.u8()?);
    let id = c.take(id_len)?;
    let id = std::str::from_utf8(id).map_err(|_| bad_label("machine id is not ASCII"))?;
    let machine = Machine::from_id(id)
        .filter(|m| m.id() == id)
        .ok_or_else(|| err(format!("unknown machine '{}' in label", truncate(id, 40))))?;
    let word_bits = u32::from(c.u8()?);
    if word_bits != machine.word_bits() {
        return Err(bad_label(format!(
            "word size {word_bits} does not match the {} ({} bits)",
            machine.name(),
            machine.word_bits()
        )));
    }
    let order_code = c.u8()?;
    let seed = c.u32()?;
    let order = match (machine.is_octet_addressed(), order_code) {
        (false, b'-') => None,
        (true, b'N') => None,
        (true, b'B') => Some(ByteOrder::Big),
        (true, b'L') => Some(ByteOrder::Little),
        (true, b'P') => Some(ByteOrder::Pdp),
        (true, b'M') => Some(ByteOrder::Mystery { seed }),
        _ => {
            return Err(err(format!(
                "unknown byte order code {:?} for the {}",
                char::from(order_code),
                machine.name()
            )))
        }
    };
    let nfields = c.u32()? as usize;
    if nfields == 0 || nfields > MAX_FIELDS {
        return Err(bad_label(format!(
            "field count {nfields} outside 1..={MAX_FIELDS}"
        )));
    }
    let units = c.u32()? as usize;
    // Every entry needs at least 16 octets: cap allocation by the remaining input.
    if nfields > (bytes.len() - c.pos) / 16 {
        return Err(err(
            "truncated record: directory is shorter than its field count",
        ));
    }
    let mut fields = Vec::with_capacity(nfields);
    let mut data_end = 0u32;
    for _ in 0..nfields {
        let plen = usize::from(c.u16()?);
        if plen > MAX_PATH_BYTES {
            return Err(bad_label(format!(
                "field path longer than {MAX_PATH_BYTES} octets"
            )));
        }
        let path = std::str::from_utf8(c.take(plen)?)
            .map_err(|_| bad_label("field path is not UTF-8"))?
            .to_string();
        let kind = c.u8()?;
        let sub = c.u8()?;
        let param = c.u32()?;
        let offset = c.u32()?;
        let count = c.u32()?;
        let f = Field {
            path,
            kind,
            sub,
            param,
            offset,
            count,
        };
        validate_field(machine, &f, units)?;
        // Fields must not overlap (the encoder writes them in order); otherwise a small record
        // could make the decoder materialise the same data thousands of times.
        if f.count > 0 {
            if f.offset < data_end {
                return Err(bad_label(format!(
                    "field {} overlaps the previous field",
                    display_path(&truncate(&f.path, 60))
                )));
            }
            data_end = f.offset + f.count;
        }
        fields.push(f);
    }
    let data = &bytes[c.pos..];
    let (words, octets) = if machine.is_octet_addressed() {
        if data.len() != units {
            return Err(if data.len() < units {
                err(format!(
                    "truncated record: {} data octets, label promises {units}",
                    data.len()
                ))
            } else {
                bad_label(format!(
                    "{} trailing octets after the data area",
                    data.len() - units
                ))
            });
        }
        (Vec::new(), data.to_vec())
    } else {
        let need = machine
            .packing()
            .packed_len(units as u64, machine.word_bits());
        if data.len() as u64 != need {
            return Err(if (data.len() as u64) < need {
                err(format!(
                    "truncated record: {} data octets, {units} words need {need}",
                    data.len()
                ))
            } else {
                bad_label(format!(
                    "{} octets of data, {units} words need exactly {need}",
                    data.len()
                ))
            });
        }
        let words =
            unpack_words(machine, data, units).map_err(|e| err(format!("bad tape frame: {e}")))?;
        (words, Vec::new())
    };
    Ok(Record {
        machine,
        order,
        fields,
        words,
        bytes: octets,
        units,
    })
}

fn validate_field(machine: Machine, f: &Field, units: usize) -> Result<(), CodecError> {
    let octet = machine.is_octet_addressed();
    let fail = |why: &str| {
        Err(bad_label(format!(
            "field {}: {why}",
            display_path(&truncate(&f.path, 60))
        )))
    };
    let expected: u64 = match f.kind {
        KIND_NULL | KIND_EMPTY_OBJECT | KIND_EMPTY_ARRAY => {
            if f.sub != 0 || f.param != 0 {
                return fail("unexpected parameters");
            }
            0
        }
        KIND_BOOL => {
            if u32::from(f.sub) != machine.bool_bits() {
                return fail("boolean width does not match the machine");
            }
            if octet {
                u64::from(f.sub / 8)
            } else {
                1
            }
        }
        KIND_INT => {
            if !machine.int_widths().contains(&u32::from(f.sub)) {
                return fail("integer width not supported by the machine");
            }
            if octet {
                u64::from(f.sub / 8)
            } else {
                1
            }
        }
        KIND_FLOAT => {
            let Some(fmt) = FloatFormat::from_code(f.sub) else {
                return fail("unknown float format");
            };
            if !machine.float_formats().contains(&fmt) {
                return fail("float format not available on the machine");
            }
            if octet {
                u64::from(fmt.bits() / 8)
            } else {
                u64::from(fmt.bits() / machine.word_bits())
            }
        }
        KIND_TEXT => {
            let Some(cs) = Charset::from_code(f.sub) else {
                return fail("unknown character set");
            };
            if !machine.charsets().contains(&cs) {
                return fail("character set not available on the machine");
            }
            let n = u64::from(f.param);
            match cs.word_layout() {
                Some((_, per, _)) => n.div_ceil(per as u64),
                None if cs == Charset::Rad50 => n.div_ceil(3) * 2,
                None => n,
            }
        }
        KIND_PACKED => {
            if machine != Machine::Ibm360 || f.sub > 1 || f.param > 31 {
                return fail("bad packed decimal parameters");
            }
            if !(1..=16).contains(&f.count) {
                return fail("packed decimal length must be 1..16 octets");
            }
            u64::from(f.count)
        }
        _ => return fail("unknown field kind"),
    };
    if u64::from(f.count) != expected {
        return fail("unit count does not match the field type");
    }
    if u64::from(f.offset) + u64::from(f.count) > units as u64 {
        return fail("field extends beyond the data area");
    }
    Ok(())
}

struct Decoded {
    value: JsonValue,
    orders: Vec<ByteOrder>,
    negative_zero: bool,
}

fn decode_field(rec: &Record, f: &Field, ctx: &mut OrderCtx) -> Result<Decoded, CodecError> {
    let machine = rec.machine;
    let octet = machine.is_octet_addressed();
    let start = f.offset as usize;
    let end = start + f.count as usize;
    let words = rec.words.get(start..end).unwrap_or(&[]);
    let bytes = rec.bytes.get(start..end).unwrap_or(&[]);
    let mut orders = Vec::new();
    let mut take_unit = |chunk: &[u8], kind: UnitKind, orders: &mut Vec<ByteOrder>| -> u128 {
        let be = if chunk.len() >= 2 {
            let o = ctx.resolve(kind);
            orders.push(o);
            permute_bytes(chunk, o)
        } else {
            chunk.to_vec()
        };
        be.iter().fold(0u128, |acc, &b| (acc << 8) | u128::from(b))
    };
    let at = || display_path(&f.path);
    let mut negative_zero = false;
    let value = match f.kind {
        KIND_NULL => JsonValue::Null,
        KIND_EMPTY_OBJECT => JsonValue::Object(Vec::new()),
        KIND_EMPTY_ARRAY => JsonValue::Array(Vec::new()),
        KIND_BOOL => {
            let w = if octet {
                take_unit(bytes, UnitKind::Int, &mut orders)
            } else {
                u128::from(words.first().copied().unwrap_or(0))
            };
            JsonValue::Bool(w != 0)
        }
        KIND_INT => {
            let bits = u32::from(f.sub);
            let w = if octet {
                take_unit(bytes, UnitKind::Int, &mut orders) as u64
            } else {
                words.first().copied().unwrap_or(0)
            };
            negative_zero = is_negative_zero(w, bits, machine.int_repr());
            JsonValue::Int(word_to_int(w, bits, machine.int_repr()))
        }
        KIND_FLOAT => {
            let fmt = FloatFormat::from_code(f.sub).ok_or_else(|| bad_label("float format"))?;
            let bits = if octet {
                take_unit(bytes, UnitKind::Float, &mut orders)
            } else {
                let wb = machine.word_bits();
                words
                    .iter()
                    .fold(0u128, |acc, &w| (acc << wb) | u128::from(w))
            };
            let v = fmt
                .decode(bits)
                .map_err(|e| err(format!("{e} at {}", at())))?;
            JsonValue::Float(v)
        }
        KIND_TEXT => {
            let cs = Charset::from_code(f.sub).ok_or_else(|| bad_label("character set"))?;
            let n = f.param as usize;
            let codes: Vec<u16> = if let Some((bpc, per, _)) = cs.word_layout() {
                let wb = machine.word_bits();
                (0..n)
                    .map(|i| {
                        let w = words.get(i / per).copied().unwrap_or(0);
                        let shift = wb - ((i % per) as u32 + 1) * bpc;
                        ((w >> shift) & mask(bpc)) as u16
                    })
                    .collect()
            } else if cs == Charset::Rad50 {
                let mut rad = Vec::with_capacity(bytes.len() / 2);
                for chunk in bytes.as_chunks::<2>().0 {
                    rad.push(take_unit(&chunk[..], UnitKind::Text16, &mut orders) as u16);
                }
                let mut codes = rad50_unpack(&rad).map_err(|e| err(format!("{e} at {}", at())))?;
                codes.truncate(n);
                codes
            } else {
                bytes.iter().map(|&b| u16::from(b)).collect()
            };
            JsonValue::String(
                cs.decode(&codes)
                    .map_err(|e| err(format!("{e} at {}", at())))?,
            )
        }
        KIND_PACKED => {
            let (digits, neg) =
                packed_decimal_decode(bytes).map_err(|e| err(format!("{e} at {}", at())))?;
            if f.sub == 0 {
                let trimmed = digits.trim_start_matches('0');
                let n: i128 = if trimmed.is_empty() {
                    0
                } else if trimmed.len() > 19 {
                    i128::MAX
                } else {
                    trimmed.parse().unwrap_or(i128::MAX)
                };
                let n = if neg { -n } else { n };
                let n = i64::try_from(n).map_err(|_| {
                    err(format!(
                        "packed decimal integer at {} does not fit 64 bits",
                        at()
                    ))
                })?;
                JsonValue::Int(n)
            } else {
                JsonValue::Float(
                    decimal_to_float(&digits, f.param, neg)
                        .map_err(|e| err(format!("{e} at {}", at())))?,
                )
            }
        }
        _ => return Err(bad_label("unknown field kind")),
    };
    Ok(Decoded {
        value,
        orders,
        negative_zero,
    })
}

fn decode_all(rec: &Record) -> Result<Vec<Decoded>, CodecError> {
    let mut ctx = OrderCtx::new(rec.machine, rec.order);
    rec.fields
        .iter()
        .map(|f| decode_field(rec, f, &mut ctx))
        .collect()
}

/// Decode a record produced by [`encode_json`] back into JSON. Floats come back with the
/// machine's precision and text within its character set (e.g. SIXBIT is upper case only).
pub fn decode(bytes: &[u8]) -> Result<JsonValue, CodecError> {
    let rec = parse_record(bytes)?;
    let decoded = decode_all(&rec)?;
    let mut root = Node::Unset;
    for (f, d) in rec.fields.iter().zip(decoded) {
        let segs = parse_path(&f.path).map_err(bad_label)?;
        insert(&mut root, &segs, d.value).map_err(bad_label)?;
    }
    Ok(node_to_json(root))
}

// ============================================================================
// Listing
// ============================================================================

fn type_label(machine: Machine, f: &Field) -> String {
    match f.kind {
        KIND_NULL => "NULL".into(),
        KIND_EMPTY_OBJECT => "EMPTY OBJECT".into(),
        KIND_EMPTY_ARRAY => "EMPTY ARRAY".into(),
        KIND_BOOL => format!("LOGICAL{}", f.sub),
        KIND_INT => format!(
            "INT{}{}",
            f.sub,
            if machine.int_repr() == IntRepr::OnesComplement {
                " 1S-COMP"
            } else {
                ""
            }
        ),
        KIND_FLOAT => FloatFormat::from_code(f.sub)
            .map_or("FLOAT", |x| x.label())
            .to_string(),
        KIND_TEXT => format!(
            "{}({})",
            Charset::from_code(f.sub).map_or("TEXT", |c| c.label()),
            f.param
        ),
        KIND_PACKED => format!("PACKED DECIMAL SCALE {}", f.param),
        _ => "?".into(),
    }
}

fn render_value(v: &JsonValue) -> String {
    let s = match v {
        JsonValue::Float(x) => format!("{x:?}"),
        other => emit_standard_json(other),
    };
    truncate(&s, 60)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// A period-appropriate core dump of a record: octal words for DEC (PDP-11 as octal octets),
/// CDC and UNIVAC; hexadecimal octets for IBM, VAX and the baselines; one annotation per field.
pub fn listing(bytes: &[u8]) -> Result<String, CodecError> {
    let rec = parse_record(bytes)?;
    let decoded = decode_all(&rec)?;
    let m = rec.machine;
    let cm = m.comment();
    let mut out = String::new();
    let repr = match m.int_repr() {
        IntRepr::OnesComplement => "ONES' COMPLEMENT",
        IntRepr::TwosComplement => "TWO'S COMPLEMENT",
    };
    let _ = writeln!(
        out,
        "{cm} API MYSTIFIER CORE DUMP -- {} ({}-BIT WORDS, {repr})",
        m.name(),
        m.word_bits()
    );
    let order = match rec.order {
        _ if !m.is_octet_addressed() => "N/A (WORD ADDRESSED)".to_string(),
        None => "NATIVE".to_string(),
        Some(ByteOrder::Mystery { seed }) => {
            format!("MYSTERY (SEED {seed:#010X}, ENTERPRISE-MANDATED)")
        }
        Some(o) => o.id().to_ascii_uppercase(),
    };
    let _ = writeln!(
        out,
        "{cm} PACKING: {}   BYTE ORDER: {order}   RADIX: {}",
        m.packing().label(),
        if m.hex_listing() { "HEX" } else { "OCTAL" }
    );
    let unit_name = if m.is_octet_addressed() {
        "OCTETS"
    } else {
        "WORDS"
    };
    let _ = writeln!(
        out,
        "{cm} FIELDS: {}   DATA: {} {unit_name}   RECORD: {} OCTETS",
        rec.fields.len(),
        rec.units,
        bytes.len()
    );
    let _ = writeln!(out, "{cm}");

    let (per_line, addr_width): (usize, usize) = if m.is_octet_addressed() {
        if m.hex_listing() {
            (16, 8)
        } else {
            (8, 6)
        }
    } else {
        (
            match m.word_bits() {
                12 => 8,
                18 => 6,
                36 => 4,
                _ => 2,
            },
            6,
        )
    };
    let unit_text = |i: usize| -> String {
        if m.is_octet_addressed() {
            let b = rec.bytes.get(i).copied().unwrap_or(0);
            if m.hex_listing() {
                format!("{b:02X}")
            } else {
                format!("{b:03o}")
            }
        } else {
            let w = rec.words.get(i).copied().unwrap_or(0);
            let digits = m.word_bits().div_ceil(3) as usize;
            format!("{w:0digits$o}")
        }
    };
    let unit_w = if m.is_octet_addressed() {
        if m.hex_listing() {
            2
        } else {
            3
        }
    } else {
        m.word_bits().div_ceil(3) as usize
    };
    let data_width = if m.hex_listing() {
        per_line * unit_w + per_line / 4 - 1
    } else {
        per_line * (unit_w + 1) - 1
    };
    let addr = |a: usize| {
        if m.hex_listing() {
            format!("{a:0addr_width$X}")
        } else {
            format!("{a:0addr_width$o}")
        }
    };
    let join = |from: usize, to: usize| -> String {
        let mut s = String::new();
        for i in from..to {
            if i > from {
                if m.hex_listing() {
                    if (i - from).is_multiple_of(4) {
                        s.push(' ');
                    }
                } else {
                    s.push(' ');
                }
            }
            s.push_str(&unit_text(i));
        }
        s
    };

    let mut cursor = 0usize;
    for (f, d) in rec.fields.iter().zip(&decoded) {
        let start = f.offset as usize;
        let end = start + f.count as usize;
        if start > cursor {
            let _ = writeln!(
                out,
                "{}  {:<data_width$}  (ALIGNMENT)",
                addr(cursor),
                join(cursor, start.min(cursor + per_line))
            );
        }
        let mut note = format!(
            "{}  {}  {}",
            display_path(&truncate(&f.path, 40)),
            type_label(m, f),
            render_value(&d.value)
        );
        if d.negative_zero {
            note.push_str(" (-0)");
        }
        if rec.order.is_some() && !d.orders.is_empty() {
            let letters: String = d.orders.iter().take(8).map(|o| o.letter()).collect();
            let _ = write!(note, "  ORDER {letters}");
        }
        if start == end {
            let _ = writeln!(out, "{}  {:<data_width$}  {note}", addr(start), "");
        } else {
            let mut line_start = start;
            let mut first = true;
            while line_start < end {
                let line_end = (line_start + per_line).min(end);
                let data = join(line_start, line_end);
                if first {
                    let _ = writeln!(out, "{}  {data:<data_width$}  {note}", addr(line_start));
                    first = false;
                } else {
                    let _ = writeln!(out, "{}  {data}", addr(line_start));
                }
                line_start = line_end;
            }
        }
        cursor = cursor.max(end);
    }
    let _ = writeln!(out, "{cm} END OF RECORD");
    Ok(out)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broken_json::parse_standard_json;

    fn json(s: &str) -> JsonValue {
        parse_standard_json(s).expect("test JSON")
    }

    fn octal(s: &str) -> u128 {
        u128::from_str_radix(s, 8).unwrap()
    }

    // ---- integers -----------------------------------------------------------------------

    #[test]
    fn ones_complement_integers_and_negative_zero() {
        // Ones' complement: -n is the bitwise complement of n.
        assert_eq!(int_to_word(-1, 18, IntRepr::OnesComplement), Some(0o777776));
        assert_eq!(
            int_to_word(-1, 60, IntRepr::OnesComplement),
            Some(0o7777_7777_7777_7777_7776)
        );
        assert_eq!(int_to_word(0, 36, IntRepr::OnesComplement), Some(0));
        // All ones is negative zero and decodes as 0.
        assert_eq!(word_to_int(0o777777, 18, IntRepr::OnesComplement), 0);
        assert!(is_negative_zero(0o777777, 18, IntRepr::OnesComplement));
        assert!(!is_negative_zero(0o777777, 18, IntRepr::TwosComplement));
        assert_eq!(word_to_int(0o777776, 18, IntRepr::OnesComplement), -1);
        // Range is symmetric: +/-(2^17 - 1).
        assert_eq!(
            int_to_word(131_071, 18, IntRepr::OnesComplement),
            Some(0o377777)
        );
        assert_eq!(
            int_to_word(-131_071, 18, IntRepr::OnesComplement),
            Some(0o400000)
        );
        assert_eq!(int_to_word(-131_072, 18, IntRepr::OnesComplement), None);
    }

    #[test]
    fn twos_complement_integers() {
        assert_eq!(int_to_word(-1, 12, IntRepr::TwosComplement), Some(0o7777));
        assert_eq!(
            int_to_word(-2048, 12, IntRepr::TwosComplement),
            Some(0o4000)
        );
        assert_eq!(int_to_word(2048, 12, IntRepr::TwosComplement), None);
        assert_eq!(word_to_int(0o4000, 12, IntRepr::TwosComplement), -2048);
        assert_eq!(
            int_to_word(i64::MIN, 64, IntRepr::TwosComplement),
            Some(1 << 63)
        );
        assert_eq!(word_to_int(1 << 63, 64, IntRepr::TwosComplement), i64::MIN);
    }

    #[test]
    fn word_overflow_is_e4518() {
        let e = encode_json(&json("{\"n\":2048}"), Machine::Pdp8, None).unwrap_err();
        assert_eq!(e.0, "E-4518");
        assert!(
            e.1.contains("12-bit") && e.1.contains("-2048..2047"),
            "{}",
            e.1
        );
        assert!(encode_json(&json("{\"n\":-2048}"), Machine::Pdp8, None).is_ok());
        let e = encode_json(&json("[131072]"), Machine::Pdp1, None).unwrap_err();
        assert!(e.1.contains("ones' complement"), "{}", e.1);
        let e = encode_json(&json("[2147483648]"), Machine::Pdp11, None).unwrap_err();
        assert!(e.1.contains("PDP-11"), "{}", e.1);
    }

    // ---- byte order ---------------------------------------------------------------------

    #[test]
    fn pdp11_middle_endian_long() {
        // The NUXI problem: 0x0A0B0C0D is stored 0B 0A 0D 0C on the PDP-11.
        let be = [0x0A, 0x0B, 0x0C, 0x0D];
        assert_eq!(
            permute_bytes(&be, ByteOrder::Pdp),
            vec![0x0B, 0x0A, 0x0D, 0x0C]
        );
        assert_eq!(
            permute_bytes(&be, ByteOrder::Little),
            vec![0x0D, 0x0C, 0x0B, 0x0A]
        );
        assert_eq!(permute_bytes(&be, ByteOrder::Big), be.to_vec());
        // And in a real record (0x0A0B0C0D = 168496141 needs a 32-bit long).
        let rec = encode_json(&json("[168496141]"), Machine::Pdp11, None).unwrap();
        assert!(rec.ends_with(&[0x0B, 0x0A, 0x0D, 0x0C]));
        // VAX longwords are little-endian.
        let rec = encode_json(&json("[168496141]"), Machine::Vax, None).unwrap();
        assert!(rec.ends_with(&[0x0D, 0x0C, 0x0B, 0x0A]));
        let rec = encode_json(&json("[168496141]"), Machine::Ibm360, None).unwrap();
        assert!(rec.ends_with(&[0x0A, 0x0B, 0x0C, 0x0D]));
    }

    #[test]
    fn byte_order_parsing() {
        assert_eq!(ByteOrder::from_id("NUXI"), Some(ByteOrder::Pdp));
        assert_eq!(
            ByteOrder::from_id("mystery"),
            Some(ByteOrder::Mystery {
                seed: DEFAULT_MYSTERY_SEED
            })
        );
        assert_eq!(
            ByteOrder::from_id("mystery:0x10"),
            Some(ByteOrder::Mystery { seed: 16 })
        );
        assert!(ByteOrder::parse("sideways")
            .unwrap_err()
            .1
            .contains("sideways"));
        assert!(Machine::parse("eniac").unwrap_err().1.contains("eniac"));
    }

    #[test]
    fn mystery_order_differs_between_words_and_round_trips() {
        let orders = mystery_orders(42, 16);
        let distinct: HashSet<_> = orders.iter().map(|o| o.code()).collect();
        assert_eq!(distinct.len(), 3, "{orders:?}");
        let val = json("[168496141,168496141,168496141,168496141,168496141,168496141,168496141,168496141,1.5,\"HELLO\"]");
        for machine in [Machine::Vax, Machine::Pdp11, Machine::Ibm360, Machine::X86] {
            let rec = encode_json(&val, machine, Some(ByteOrder::Mystery { seed: 42 })).unwrap();
            assert_eq!(decode(&rec).unwrap(), val, "{machine:?}");
            let other = encode_json(&val, machine, Some(ByteOrder::Mystery { seed: 43 })).unwrap();
            assert_ne!(rec, other);
        }
        // The eight identical longwords are not all laid out the same way.
        let rec = encode_json(&val, Machine::Vax, Some(ByteOrder::Mystery { seed: 42 })).unwrap();
        let data = &rec[rec.len() - (8 * 4 + 4 + 5)..];
        let layouts: HashSet<&[u8]> = data[..32].chunks(4).collect();
        assert!(layouts.len() >= 2, "{layouts:?}");
    }

    #[test]
    fn explicit_order_rejected_on_word_machines() {
        let e = encode_json(&json("[1]"), Machine::Pdp10, Some(ByteOrder::Little)).unwrap_err();
        assert!(e.1.contains("word-addressed"), "{}", e.1);
    }

    // ---- bit packing --------------------------------------------------------------------

    #[test]
    fn bit_packing() {
        // Two 12-bit words in three octets, MSB first.
        assert_eq!(pack_bits(&[0o1234, 0o5677], 12), vec![0x29, 0xCB, 0xBF]);
        assert_eq!(
            unpack_bits(&[0x29, 0xCB, 0xBF], 12, 2).unwrap(),
            vec![0o1234, 0o5677]
        );
        // One 36-bit word: 4.5 octets, low nibble padded with zeros.
        let p = pack_bits(&[0o201400000000], 36);
        assert_eq!(p, vec![0x40, 0xC0, 0x00, 0x00, 0x00]);
        assert!(unpack_bits(&[0x40, 0xC0, 0, 0, 0x01], 36, 1).is_err());
        // Two 60-bit words in 15 octets.
        assert_eq!(pack_bits(&[1, 2], 60).len(), 15);
        assert_eq!(
            unpack_bits(&pack_bits(&[1, 2], 60), 60, 2).unwrap(),
            vec![1, 2]
        );
    }

    #[test]
    fn core_dump_and_paper_tape() {
        // Core-dump mode: bits 0-31 in frames 1-4, bits 32-35 right-justified in frame 5.
        let w = 0o123456701234u64;
        let f = pack_core_dump(&[w]);
        assert_eq!(f, vec![0x29, 0xCB, 0xB8, 0x29, 0x0C]);
        assert_eq!(unpack_core_dump(&f).unwrap(), vec![w]);
        assert!(unpack_core_dump(&[0, 0, 0, 0, 0x10]).is_err());
        // Read-in mode: three six-bit frames, channel 8 punched.
        let t = pack_paper_tape(&[0o123456]);
        assert_eq!(t, vec![0x80 | 0o12, 0x80 | 0o34, 0x80 | 0o56]);
        assert_eq!(unpack_paper_tape(&t).unwrap(), vec![0o123456]);
        assert!(unpack_paper_tape(&[0o12, 0x80, 0x80]).is_err());
    }

    // ---- character sets -----------------------------------------------------------------

    #[test]
    fn sixbit_and_ascii_packing() {
        // DEC SIXBIT: 'A' = 41 octal, space = 0; SIXBIT /DSK/ = 446353000000.
        assert_eq!(sixbit_from_char('A'), Some(0o41));
        assert_eq!(sixbit_from_char(' '), Some(0));
        assert_eq!(sixbit_to_char(0o41), 'A');
        let rec = encode_json_with(
            &json("[\"DSK\"]"),
            Machine::Pdp10,
            &EncodeOptions {
                charset: Some(Charset::Sixbit),
                ..Default::default()
            },
        )
        .unwrap();
        let words = unpack_core_dump(&rec[rec.len() - 5..]).unwrap();
        assert_eq!(words, vec![0o446353000000]);
        // PDP-10 ASCII: five 7-bit characters left-justified, bit 35 zero.
        // "ABCDE" = 1000001 1000010 1000011 1000100 1000101 0 = 0o406050342212.
        let rec = encode_json(&json("[\"ABCDE\"]"), Machine::Pdp10, None).unwrap();
        let words = unpack_core_dump(&rec[rec.len() - 5..]).unwrap();
        assert_eq!(words, vec![0o406050342212]);
        assert_eq!(words[0] & 1, 0);
    }

    #[test]
    fn rad50_reference_values() {
        // PAL-11R: RESULT=((C1*50)+C2)*50+C3; "ABC" = 3223 octal (1683), "DEF" = 6606.
        assert_eq!(rad50_encode("ABC").unwrap(), vec![0o3223]);
        assert_eq!(rad50_encode("ABCDEF").unwrap(), vec![1683, 6606]);
        // "DK" padded with a space: (4*050+13)*050+0 = 15270 octal (formula above).
        assert_eq!(rad50_encode("DK").unwrap(), vec![0o15270]);
        // Table: space 0, A-Z 1-32, $ 33, . 34, (%) 35, 0-9 36-47 (octal).
        assert_eq!(rad50_from_char(' '), Some(0));
        assert_eq!(rad50_from_char('Z'), Some(0o32));
        assert_eq!(rad50_from_char('$'), Some(0o33));
        assert_eq!(rad50_from_char('.'), Some(0o34));
        assert_eq!(rad50_from_char('0'), Some(0o36));
        assert_eq!(rad50_from_char('9'), Some(0o47));
        assert_eq!(rad50_decode(&[0o3223]).unwrap(), "ABC");
        assert!(rad50_decode(&[64000]).is_err());
        assert_eq!(rad50_encode("a-b"), Err('-'));
    }

    #[test]
    fn fiodec_table() {
        // PDP-1 Handbook concise codes: a=61, j=41, s=22, 0=20, 1=01, ','=33, '.'=73,
        // space 00, lower case 72, upper case 74, carriage return 77.
        assert_eq!(fiodec_encode("a").unwrap(), vec![0o61]);
        assert_eq!(fiodec_encode("jsz").unwrap(), vec![0o41, 0o22, 0o31]);
        assert_eq!(
            fiodec_encode("01 ,.").unwrap(),
            vec![0o20, 0o01, 0o00, 0o33, 0o73]
        );
        assert_eq!(fiodec_encode("Ab").unwrap(), vec![0o74, 0o61, 0o72, 0o62]);
        assert_eq!(fiodec_encode("-+\n").unwrap(), vec![0o54, 0o74, 0o54, 0o77]);
        assert_eq!(fiodec_decode(&[0o74, 0o61, 0o72, 0o62]).unwrap(), "Ab");
        assert_eq!(fiodec_encode("{"), Err('{'));
        // Three codes per 18-bit word.
        let rec = encode_json(&json("[\"abc\"]"), Machine::Pdp1, None).unwrap();
        let words = unpack_paper_tape(&rec[rec.len() - 3..]).unwrap();
        assert_eq!(words, vec![0o616263]);
    }

    #[test]
    fn fieldata_table() {
        // UNIVAC 1100 Fieldata: @ 00, space 05, A 06, Z 37, ) 40, 0 60, 9 71, . 75, stop 77.
        assert_eq!(fieldata_from_char('@'), Some(0o00));
        assert_eq!(fieldata_from_char(' '), Some(0o05));
        assert_eq!(fieldata_from_char('A'), Some(0o06));
        assert_eq!(fieldata_from_char('Z'), Some(0o37));
        assert_eq!(fieldata_from_char(')'), Some(0o40));
        assert_eq!(fieldata_from_char('0'), Some(0o60));
        assert_eq!(fieldata_from_char('9'), Some(0o71));
        assert_eq!(fieldata_from_char('.'), Some(0o75));
        assert_eq!(fieldata_to_char(0o77), '≠');
        assert_eq!(fieldata_from_char('a'), None);
    }

    #[test]
    fn display_code_table() {
        // CDC display code (64-character set): : 00, A 01, Z 32, 0 33, 9 44, + 45, space 55,
        // . 57, ; 77; CDC graphics such as ≡ map to the same code as their ASCII equivalent.
        assert_eq!(display_code_from_char(':'), Some(0o00));
        assert_eq!(display_code_from_char('A'), Some(0o01));
        assert_eq!(display_code_from_char('Z'), Some(0o32));
        assert_eq!(display_code_from_char('0'), Some(0o33));
        assert_eq!(display_code_from_char('9'), Some(0o44));
        assert_eq!(display_code_from_char('+'), Some(0o45));
        assert_eq!(display_code_from_char(' '), Some(0o55));
        assert_eq!(display_code_from_char('.'), Some(0o57));
        assert_eq!(display_code_from_char(';'), Some(0o77));
        assert_eq!(display_code_from_char('≡'), Some(0o60));
        assert_eq!(display_code_to_char(0o60), '#');
        for code in 0..64u8 {
            assert_eq!(
                display_code_from_char(display_code_to_char(code)),
                Some(code)
            );
        }
        // Ten characters per 60-bit word, space padded.
        let rec = encode_json(&json("[\"cdc\"]"), Machine::Cdc6600, None).unwrap();
        let words = unpack_bits(&rec[rec.len() - 8..], 60, 1).unwrap();
        assert_eq!(words, vec![0o0304_0355_5555_5555_5555]);
        assert_eq!(decode(&rec).unwrap(), json("[\"CDC\"]"));
    }

    #[test]
    fn pdp8_text() {
        // PAL-8 TEXT: ASCII AND 77, two per word: "AB" = 0102.
        assert_eq!(pdp8_trimmed_from_char('A'), Some(0o01));
        assert_eq!(pdp8_trimmed_from_char(' '), Some(0o40));
        let rec = encode_json(&json("[\"AB\"]"), Machine::Pdp8, None).unwrap();
        let words = unpack_bits(&rec[rec.len() - 2..], 12, 1).unwrap();
        assert_eq!(words, vec![0o0102]);
        // Lower case needs 8-bit ASCII (mark bit set), one character per word.
        let rec = encode_json(&json("[\"a\"]"), Machine::Pdp8, None).unwrap();
        let words = unpack_bits(&rec[rec.len() - 2..], 12, 1).unwrap();
        assert_eq!(words, vec![0o341]);
        assert_eq!(decode(&rec).unwrap(), json("[\"a\"]"));
    }

    #[test]
    fn ebcdic_table_matches_encoding_module() {
        // CP037: 'A' = C1, 'a' = 81, '0' = F0, space = 40, '!' = 5A, '[' = BA.
        assert_eq!(ebcdic037_from_char('A'), Some(0xC1));
        assert_eq!(ebcdic037_from_char('a'), Some(0x81));
        assert_eq!(ebcdic037_from_char('0'), Some(0xF0));
        assert_eq!(ebcdic037_from_char(' '), Some(0x40));
        for b in 0x20u8..0x7F {
            let c = char::from(b);
            let mine = ebcdic037_from_char(c).expect("printable ASCII in CP037");
            assert_eq!(
                crate::encoding::encode_ebcdic037(&c.to_string()),
                vec![mine],
                "{c:?}"
            );
            assert_eq!(ebcdic037_to_char(mine), Some(c));
        }
        let e = encode_json(&json("[\"€\"]"), Machine::Ibm360, None).unwrap_err();
        assert!(e.1.contains('€') && e.1.contains("IBM"), "{}", e.1);
    }

    #[test]
    fn case_folding_and_unrepresentable() {
        let rec = encode_json(&json("{\"s\":\"hello\"}"), Machine::Univac1108, None).unwrap();
        assert_eq!(decode(&rec).unwrap(), json("{\"s\":\"HELLO\"}"));
        let e = encode_json(&json("[\"a{b\"]"), Machine::Cdc6600, None).unwrap_err();
        assert!(e.1.contains("'{'") && e.1.contains("CDC 6600"), "{}", e.1);
        // PDP-11 prefers RADIX-50 when it fits, ASCII otherwise.
        let rec = encode_json(&json("[\"FILE.DAT\",\"hi!\"]"), Machine::Pdp11, None).unwrap();
        assert!(listing(&rec).unwrap().contains("RADIX-50(8)"));
        assert_eq!(decode(&rec).unwrap(), json("[\"FILE.DAT\",\"hi!\"]"));
    }

    // ---- floating point -----------------------------------------------------------------

    fn dec_bytes(fmt: FloatFormat, v: f64) -> Vec<u8> {
        let bits = fmt.encode(v).unwrap();
        permute_bytes(&be_bytes(bits, (fmt.bits() / 8) as usize), ByteOrder::Pdp)
    }

    #[test]
    fn vax_reference_values() {
        // VAX Architecture Reference Manual: F_floating 1.0 = 0x00004080 as a longword, i.e.
        // memory 80 40 00 00; D_floating likewise with zero low words; G_floating 1.0 has
        // exponent 1025 -> first word 0x4010.
        assert_eq!(dec_bytes(FloatFormat::DecF, 1.0), vec![0x80, 0x40, 0, 0]);
        assert_eq!(dec_bytes(FloatFormat::DecF, -1.0), vec![0x80, 0xC0, 0, 0]);
        assert_eq!(dec_bytes(FloatFormat::DecF, 0.5), vec![0x00, 0x40, 0, 0]);
        assert_eq!(
            dec_bytes(FloatFormat::DecD, 1.0),
            vec![0x80, 0x40, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            dec_bytes(FloatFormat::VaxG, 1.0),
            vec![0x10, 0x40, 0, 0, 0, 0, 0, 0]
        );
        // F_floating is the IEEE single layout with the exponent bias 2 higher (value x4).
        assert_eq!(
            FloatFormat::DecF.encode(std::f64::consts::PI).unwrap(),
            u128::from((std::f64::consts::PI as f32).to_bits() + (2 << 23))
        );
        // D keeps 56 bits, so binary64 values survive exactly; F rounds to 24 bits.
        let x = 0.1f64;
        assert_eq!(
            FloatFormat::DecD
                .decode(FloatFormat::DecD.encode(x).unwrap())
                .unwrap(),
            x
        );
        assert_eq!(
            FloatFormat::DecF
                .decode(FloatFormat::DecF.encode(x).unwrap())
                .unwrap(),
            f64::from(0.1f32)
        );
        // Reserved operand: sign 1 with exponent 0.
        assert!(FloatFormat::DecF
            .decode(0x8000_0000)
            .unwrap_err()
            .contains("reserved operand"));
        assert_eq!(FloatFormat::DecF.decode(0x0000_1234).unwrap(), 0.0);
        // Out of range values are rejected, tiny ones flush to zero.
        assert!(FloatFormat::DecF.encode(1e39).is_err());
        assert!(FloatFormat::DecF.encode(1.7e38).is_ok());
        assert_eq!(FloatFormat::DecF.encode(1e-40).unwrap(), 0);
        assert!(FloatFormat::VaxG.encode(1e300).is_ok());
        assert!(FloatFormat::DecD.encode(1e300).is_err());
        let e = encode_json(&json("[1e300]"), Machine::Vax, None).unwrap_err();
        assert_eq!(e.0, "E-4518");
        assert!(e.1.contains("reserved operand"), "{}", e.1);
        // PDP-11 middle-endian floats are the same bytes.
        let rec = encode_json(&json("[1.0]"), Machine::Pdp11, None).unwrap();
        assert!(rec.ends_with(&[0x80, 0x40, 0, 0]));
    }

    #[test]
    fn ibm_hfp_reference_values() {
        // System/360 Principles of Operation: 1.0 = 41100000; -118.625 = C276A000.
        assert_eq!(FloatFormat::HfpShort.encode(1.0).unwrap(), 0x4110_0000);
        assert_eq!(FloatFormat::HfpShort.encode(-118.625).unwrap(), 0xC276_A000);
        assert_eq!(
            FloatFormat::HfpLong.encode(1.0).unwrap(),
            0x4110_0000_0000_0000
        );
        // 0.1: round to nearest gives 4019999A (truncation would give 40199999).
        assert_eq!(FloatFormat::HfpShort.encode(0.1).unwrap(), 0x4019_999A);
        assert_eq!(
            FloatFormat::HfpLong.encode(0.1).unwrap(),
            0x4019_9999_9999_999A
        );
        assert_eq!(FloatFormat::HfpShort.decode(0xC276_A000).unwrap(), -118.625);
        assert_eq!(
            FloatFormat::HfpLong.decode(0x4019_9999_9999_999A).unwrap(),
            0.1
        );
        // Normalisation carry: 0.99999999 rounds up to 1.0 in six hex digits.
        assert_eq!(
            FloatFormat::HfpShort.encode(0.999_999_999).unwrap(),
            0x4110_0000
        );
        assert!(FloatFormat::HfpShort.encode(1e76).is_err());
        assert_eq!(FloatFormat::HfpShort.encode(1e-80).unwrap(), 0);
        let rec = encode_json(&json("[1.0]"), Machine::Ibm360, None).unwrap();
        assert!(rec.ends_with(&[0x41, 0x10, 0, 0]));
    }

    #[test]
    fn pdp10_and_univac_reference_values() {
        // PDP-10: 1.0 = 201400000000, -1.0 = 576400000000 (two's complement of the word),
        // 0.1 = 175631463146.
        assert_eq!(
            FloatFormat::Pdp10Single.encode(1.0).unwrap(),
            octal("201400000000")
        );
        assert_eq!(
            FloatFormat::Pdp10Single.encode(-1.0).unwrap(),
            octal("576400000000")
        );
        assert_eq!(
            FloatFormat::Pdp10Single.encode(0.1).unwrap(),
            octal("175631463146")
        );
        assert_eq!(
            FloatFormat::Pdp10Single
                .decode(octal("576400000000"))
                .unwrap(),
            -1.0
        );
        // UNIVAC 1108: same positive layout, negatives are the ones' complement.
        assert_eq!(
            FloatFormat::Univac36.encode(1.0).unwrap(),
            octal("201400000000")
        );
        assert_eq!(
            FloatFormat::Univac36.encode(-1.0).unwrap(),
            octal("576377777777")
        );
        assert_eq!(
            FloatFormat::Univac36.decode(octal("576377777777")).unwrap(),
            -1.0
        );
        assert_eq!(
            FloatFormat::Univac36.decode(octal("777777777777")).unwrap(),
            0.0
        );
    }

    #[test]
    fn cdc_reference_values() {
        // CDC 6600: 1.0 = 17204000000000000000 (coefficient 2^47, exponent -47 biased 1777).
        assert_eq!(
            FloatFormat::Cdc60.encode(1.0).unwrap(),
            octal("17204000000000000000")
        );
        assert_eq!(
            FloatFormat::Cdc60.encode(-1.0).unwrap(),
            octal("60573777777777777777")
        );
        assert_eq!(
            FloatFormat::Cdc60
                .decode(octal("17204000000000000000"))
                .unwrap(),
            1.0
        );
        assert_eq!(
            FloatFormat::Cdc60
                .decode(octal("60573777777777777777"))
                .unwrap(),
            -1.0
        );
        // Positive exponents use the 2000 bias: 2^48 = coefficient 2^47 * 2^1.
        assert_eq!(
            FloatFormat::Cdc60.encode(2f64.powi(48)).unwrap(),
            octal("20014000000000000000")
        );
        // Infinite (3777) and indefinite (1777) operands.
        assert!(FloatFormat::Cdc60
            .decode(octal("37770000000000000000"))
            .is_err());
        assert!(FloatFormat::Cdc60
            .decode(octal("17770000000000000000"))
            .is_err());
        assert!(FloatFormat::Cdc60
            .decode(octal("40000000000000000000"))
            .is_err());
    }

    #[test]
    fn pdp8_floating_point_system_reference_values() {
        // DEC-08-YQYB-D (PDP-8 Floating-Point System Programmer's Reference Manual), ch. 2:
        // exponent word, high mantissa, low mantissa (octal).
        let words = |v: f64| {
            let b = FloatFormat::Pdp8Fps.encode(v).unwrap();
            [
                (b >> 24) as u16,
                ((b >> 12) & 0o7777) as u16,
                (b & 0o7777) as u16,
            ]
        };
        assert_eq!(words(1.0), [0o0001, 0o2000, 0o0000]);
        assert_eq!(words(-1.0), [0o0001, 0o6000, 0o0000]);
        assert_eq!(words(-8.0), [0o0004, 0o6000, 0o0000]);
        assert_eq!(words(0.5), [0o0000, 0o2000, 0o0000]);
        assert_eq!(words(3.0), [0o0002, 0o3000, 0o0000]);
        assert_eq!(words(12.0), [0o0004, 0o3000, 0o0000]);
        assert_eq!(words(0.25), [0o7777, 0o2000, 0o0000]);
        assert_eq!(words(0.1), [0o7775, 0o3146, 0o3146]);
        assert_eq!(words(-0.1), [0o7775, 0o4631, 0o4632]);
        assert_eq!(words(12.3456), [0o0004, 0o3054, 0o1711]);
        assert_eq!(words(-12.3456), [0o0004, 0o4723, 0o6067]);
        assert_eq!(
            FloatFormat::Pdp8Fps.decode(octal("000460000000")).unwrap(),
            -8.0
        );
    }

    #[test]
    fn ieee_baselines() {
        let rec = encode_json(&json("[1.0]"), Machine::X86, None).unwrap();
        assert!(rec.ends_with(&[0x00, 0x00, 0x80, 0x3F]));
        let rec = encode_json(&json("[1.0]"), Machine::M68k, None).unwrap();
        assert!(rec.ends_with(&[0x3F, 0x80, 0x00, 0x00]));
        assert!(FloatFormat::IeeeSingle.encode(1e39).is_err());
        assert!(FloatFormat::IeeeSingle.decode(0x7F80_0000).is_err());
    }

    #[test]
    fn pdp1_has_no_floating_point() {
        let e = encode_json(&json("[1.5]"), Machine::Pdp1, None).unwrap_err();
        assert!(e.1.contains("no floating-point hardware"), "{}", e.1);
    }

    // ---- packed decimal -----------------------------------------------------------------

    #[test]
    fn packed_decimal() {
        // +123 = X'123C', -123 = X'123D', 1234 = X'01234C'.
        assert_eq!(
            packed_decimal_encode("123", false).unwrap(),
            vec![0x12, 0x3C]
        );
        assert_eq!(
            packed_decimal_encode("123", true).unwrap(),
            vec![0x12, 0x3D]
        );
        assert_eq!(
            packed_decimal_encode("1234", false).unwrap(),
            vec![0x01, 0x23, 0x4C]
        );
        assert_eq!(
            packed_decimal_decode(&[0x12, 0x3F]).unwrap(),
            ("123".into(), false)
        );
        assert!(packed_decimal_decode(&[0x1A, 0x3C]).is_err());
        assert!(packed_decimal_decode(&[0x12, 0x37]).is_err());
        // Integers beyond a fullword become packed decimal on the 360.
        let val = json("{\"big\":-9223372036854775808,\"money\":19.99}");
        let opts = EncodeOptions {
            float: Some(FloatChoice::PackedDecimal),
            ..Default::default()
        };
        let rec = encode_json_with(&val, Machine::Ibm360, &opts).unwrap();
        assert_eq!(decode(&rec).unwrap(), val);
        assert!(rec.ends_with(&[0x01, 0x99, 0x9C]));
        let l = listing(&rec).unwrap();
        assert!(l.contains("PACKED DECIMAL SCALE 2"), "{l}");
    }

    // ---- records ------------------------------------------------------------------------

    const SAMPLE: &str = r#"{"id":42,"neg":-7,"name":"HELLO WORLD","ok":true,"no":false,"none":null,
        "list":[1,2,{"deep":"X"}],"empty":{},"nothing":[],"weird.key[0]":"Q"}"#;

    #[test]
    fn full_round_trip_every_machine() {
        let val = json(SAMPLE);
        for machine in Machine::ALL {
            let rec = encode_json(&val, machine, None).unwrap();
            assert_eq!(decode(&rec).unwrap(), val, "{machine:?}");
            assert!(listing(&rec).unwrap().contains("END OF RECORD"));
            if machine.is_octet_addressed() {
                for order in [ByteOrder::Big, ByteOrder::Little, ByteOrder::Pdp] {
                    let rec = encode_json(&val, machine, Some(order)).unwrap();
                    assert_eq!(decode(&rec).unwrap(), val, "{machine:?} {order:?}");
                }
            }
        }
    }

    #[test]
    fn float_round_trips_with_machine_precision() {
        let val = json("{\"x\":[1.5,-2.25,1024.0,0.0]}");
        for machine in Machine::ALL.into_iter().filter(|m| *m != Machine::Pdp1) {
            let rec = encode_json(&val, machine, None).unwrap();
            assert_eq!(decode(&rec).unwrap(), val, "{machine:?}");
        }
        // Single precision rounds 0.1 to 24 bits on the VAX.
        let rec = encode_json(&json("[0.1]"), Machine::Vax, None).unwrap();
        assert_eq!(
            decode(&rec).unwrap(),
            JsonValue::Array(vec![JsonValue::Float(f64::from(0.1f32))])
        );
        // Double precision options.
        for (machine, f) in [
            (Machine::Vax, "g"),
            (Machine::Vax, "d"),
            (Machine::Ibm360, "d"),
            (Machine::X86, "double"),
        ] {
            let opts = EncodeOptions {
                float: Some(FloatChoice::parse(machine, f).unwrap()),
                ..Default::default()
            };
            let rec = encode_json_with(&json("[0.1]"), machine, &opts).unwrap();
            assert_eq!(decode(&rec).unwrap(), json("[0.1]"), "{machine:?} {f}");
        }
        assert!(FloatChoice::parse(Machine::Pdp11, "g").is_err());
        assert!(FloatChoice::parse(Machine::Pdp10, "double").is_err());
    }

    #[test]
    fn booleans_use_machine_conventions() {
        let rec = encode_json(&json("[true]"), Machine::Pdp10, None).unwrap();
        assert_eq!(
            unpack_core_dump(&rec[rec.len() - 5..]).unwrap(),
            vec![mask(36)]
        );
        let rec = encode_json(&json("[true]"), Machine::Ibm360, None).unwrap();
        assert!(rec.ends_with(&[0, 0, 0, 1]));
        let rec = encode_json(&json("[true]"), Machine::X86, None).unwrap();
        assert!(rec.ends_with(&[1]));
    }

    #[test]
    fn duplicate_keys_and_depth_rejected() {
        let dup = JsonValue::Object(vec![
            ("a".into(), JsonValue::Int(1)),
            ("a".into(), JsonValue::Int(2)),
        ]);
        assert!(encode_json(&dup, Machine::Vax, None)
            .unwrap_err()
            .1
            .contains("duplicate"));
        let mut deep = JsonValue::Int(1);
        for _ in 0..100 {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(encode_json(&deep, Machine::Vax, None).is_err());
    }

    #[test]
    fn scalar_root_and_empty_containers() {
        for v in ["42", "\"X\"", "null", "{}", "[]", "true"] {
            let val = json(v);
            let rec = encode_json(&val, Machine::Pdp10, None).unwrap();
            assert_eq!(decode(&rec).unwrap(), val, "{v}");
        }
    }

    #[test]
    fn listing_format() {
        let rec = encode_json(
            &json("{\"pi\":1.0,\"n\":-1,\"s\":\"DSK\"}"),
            Machine::Pdp10,
            None,
        )
        .unwrap();
        let l = listing(&rec).unwrap();
        assert!(
            l.starts_with(
                "; API MYSTIFIER CORE DUMP -- DEC PDP-10 (36-BIT WORDS, TWO'S COMPLEMENT)"
            ),
            "{l}"
        );
        assert!(l.contains("DEC CORE-DUMP MODE"), "{l}");
        assert!(l.contains("000000  201400000000"), "{l}");
        assert!(l.contains("$.pi  PDP-10 SINGLE FLOAT  1.0"), "{l}");
        assert!(l.contains("000001  777777777777"), "{l}");
        assert!(l.contains("000002  422471300000"), "{l}");

        let rec = encode_json(&json("{\"x\":1.0}"), Machine::Ibm360, None).unwrap();
        let l = listing(&rec).unwrap();
        assert!(
            l.starts_with("* API MYSTIFIER CORE DUMP -- IBM SYSTEM/360"),
            "{l}"
        );
        assert!(l.contains("00000000  41100000"), "{l}");
        assert!(l.contains("RADIX: HEX"), "{l}");

        let rec = encode_json(&json("[0]"), Machine::Univac1108, None).unwrap();
        assert!(listing(&rec).unwrap().starts_with(". API MYSTIFIER"));

        // Ones' complement negative zero is annotated.
        let mut rec = encode_json(&json("[0]"), Machine::Cdc6600, None).unwrap();
        let n = rec.len();
        rec[n - 8..].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0]);
        let l = listing(&rec).unwrap();
        assert!(
            l.contains("77777777777777777777") && l.contains("(-0)"),
            "{l}"
        );
        assert_eq!(decode(&rec).unwrap(), json("[0]"));

        // Mystery orders are shown per field.
        let rec = encode_json(
            &json("[1,2,3]"),
            Machine::Vax,
            Some(ByteOrder::Mystery { seed: 7 }),
        )
        .unwrap();
        let l = listing(&rec).unwrap();
        assert!(
            l.contains("MYSTERY (SEED 0x00000007") && l.contains("ORDER "),
            "{l}"
        );
    }

    // ---- robustness ---------------------------------------------------------------------

    #[test]
    fn bad_records() {
        assert!(decode(b"").unwrap_err().1.contains("truncated"));
        assert!(decode(b"NOTATAPE").unwrap_err().1.contains("magic"));
        let rec = encode_json(&json(SAMPLE), Machine::Vax, None).unwrap();
        assert!(decode(&rec[..rec.len() - 1])
            .unwrap_err()
            .1
            .contains("truncated"));
        let mut long = rec.clone();
        long.push(0);
        assert!(decode(&long).unwrap_err().1.contains("trailing"));
        let mut wrong = rec.clone();
        wrong[9..12].copy_from_slice(b"zzz");
        assert!(decode(&wrong).unwrap_err().1.contains("unknown machine"));
        // Absurd field count.
        let mut absurd = MAGIC.to_vec();
        absurd.extend_from_slice(&[3, b'v', b'a', b'x', 32, b'N', 0, 0, 0, 0]);
        absurd.extend_from_slice(&u32::MAX.to_be_bytes());
        absurd.extend_from_slice(&0u32.to_be_bytes());
        assert!(decode(&absurd).unwrap_err().1.contains("field count"));
        let huge = vec![0u8; MAX_RECORD_BYTES + 1];
        assert!(decode(&huge).unwrap_err().1.contains("limit"));
    }

    #[test]
    fn overlapping_fields_rejected() {
        let rec = encode_json(&json("[\"ABCDEFGH\",\"X\"]"), Machine::Vax, None).unwrap();
        // Point the second field (offset u32 at path+2+4) back at offset 0.
        let pos = rec
            .windows(5)
            .position(|w| w == b"[1]TT" || w == b"[1]T\x07")
            .expect("second entry");
        let mut bad = rec.clone();
        bad[pos + 9..pos + 13].copy_from_slice(&0u32.to_be_bytes());
        assert!(decode(&bad).unwrap_err().1.contains("overlaps"));
    }

    #[test]
    fn non_finite_floats_rejected_on_decode() {
        // PDP-8 exponent 3777 (2047) and CDC exponent 3776 overflow binary64.
        assert!(FloatFormat::Pdp8Fps.decode(octal("377720000000")).is_err());
        assert!(FloatFormat::Cdc60
            .decode(octal("37767777777777777777"))
            .is_err());
    }

    #[test]
    fn fuzz_decode_and_listing_never_panic() {
        let mut rng = 0x1234_5678u32;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            rng
        };
        let val = json(SAMPLE);
        let mut seeds = Vec::new();
        for machine in Machine::ALL {
            seeds.push(encode_json(&val, machine, None).unwrap());
            if machine.is_octet_addressed() {
                seeds.push(
                    encode_json(&val, machine, Some(ByteOrder::Mystery { seed: 9 })).unwrap(),
                );
            }
        }
        let floats = json("[1.5,-3.25e10,0.001]");
        for machine in Machine::ALL.into_iter().filter(|m| *m != Machine::Pdp1) {
            seeds.push(encode_json(&floats, machine, None).unwrap());
        }
        for seed in &seeds {
            for _ in 0..300 {
                let mut m = seed.clone();
                match next() % 4 {
                    0 => {
                        let i = next() as usize % m.len();
                        m[i] ^= 1 << (next() % 8);
                    }
                    1 => {
                        let i = next() as usize % m.len();
                        m[i] = next() as u8;
                    }
                    2 => m.truncate(next() as usize % m.len()),
                    _ => {
                        for _ in 0..4 {
                            let i = next() as usize % m.len();
                            m[i] = 0xFF;
                        }
                    }
                }
                let _ = decode(&m);
                let _ = listing(&m);
            }
        }
        for _ in 0..500 {
            let len = next() as usize % 64;
            let mut m = MAGIC.to_vec();
            m.extend((0..len).map(|_| next() as u8));
            let _ = decode(&m);
            let _ = listing(&m);
        }
    }

    #[test]
    fn float_codec_fuzz_round_trip() {
        // Every format must decode its own encoding to within its precision.
        let mut rng = 0xDEAD_BEEFu32;
        for _ in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            let mant = f64::from(rng) / f64::from(u32::MAX) + 0.5;
            let exp = (rng % 120) as i32 - 60;
            let v = if rng & 1 == 1 { -mant } else { mant } * 2f64.powi(exp);
            for fmt in FloatFormat::ALL {
                let bits = fmt.encode(v).unwrap();
                let back = fmt.decode(bits).unwrap();
                let rel = ((back - v) / v).abs();
                let eps = match fmt {
                    FloatFormat::HfpShort => 2f64.powi(-20),
                    FloatFormat::DecF | FloatFormat::IeeeSingle => 2f64.powi(-24),
                    FloatFormat::Pdp8Fps => 2f64.powi(-22),
                    FloatFormat::Pdp10Single | FloatFormat::Univac36 => 2f64.powi(-27),
                    FloatFormat::Cdc60 => 2f64.powi(-48),
                    _ => 0.0,
                };
                assert!(rel <= eps, "{fmt:?} {v} -> {back}");
            }
        }
    }
}
