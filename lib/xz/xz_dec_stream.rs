#![no_std]
//! `.xz` container decoder (Linux `lib/xz`), written from the file format
//! specification. It decodes a complete stream of one LZMA2 block into a buffer
//! of the caller, which also serves as the dictionary. That is what `SquashFS`
//! stores: filters other than LZMA2 and checks other than CRC32 are refused.

extern crate alloc;

use rusnux_crc32::crc32_ieee;

mod xz_dec_lzma2;

/// Why a stream was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XzError {
    /// Truncated or inconsistent input, including a failed checksum.
    Data,
    /// A valid stream that uses a feature this decoder omits.
    Unsupported,
    /// The decoded data does not fit in the destination.
    OutputFull,
}

type Result<T> = core::result::Result<T, XzError>;

const HEADER_MAGIC: &[u8] = b"\xfd7zXZ\0";
const FOOTER_MAGIC: &[u8] = b"YZ";
const CHECK_NONE: u8 = 0;
const CHECK_CRC32: u8 = 1;
const FILTER_LZMA2: u64 = 0x21;

struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Input<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(XzError::Data)?;
        let bytes = self.data.get(self.pos..end).ok_or(XzError::Data)?;
        self.pos = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn le32(&mut self) -> Result<u32> {
        let mut word = [0; 4];
        word.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(word))
    }

    /// Variable length integer: seven bits per byte, low bits first.
    fn vli(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..63).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift != 0 {
                    break;
                }
                return Ok(value);
            }
        }
        Err(XzError::Data)
    }

    /// Skips the zero bytes that align the input, counting from `start`, to four.
    fn padding(&mut self, start: usize) -> Result<()> {
        while (self.pos - start) % 4 != 0 {
            if self.byte()? != 0 {
                return Err(XzError::Data);
            }
        }
        Ok(())
    }
}

/// Sizes the block and index must agree on.
struct Block {
    unpadded: u64,
    uncompressed: u64,
}

/// Returns the check type of the stream.
fn stream_header(input: &mut Input<'_>) -> Result<u8> {
    if input.take(HEADER_MAGIC.len())? != HEADER_MAGIC {
        return Err(XzError::Data);
    }
    let flags = input.take(2)?;
    if input.le32()? != crc32_ieee(flags) {
        return Err(XzError::Data);
    }
    match (flags[0], flags[1]) {
        (0, check @ (CHECK_NONE | CHECK_CRC32)) => Ok(check),
        _ => Err(XzError::Unsupported),
    }
}

/// Parses a block header and returns its length with the declared sizes.
fn block_header(input: &mut Input<'_>) -> Result<(usize, Option<u64>, Option<u64>)> {
    let size = *input.data.get(input.pos).ok_or(XzError::Data)?;
    if size == 0 {
        return Err(XzError::Unsupported);
    }
    let len = (usize::from(size) + 1) * 4;
    let header = input.take(len)?;
    let (body, crc) = header.split_at(len - 4);
    if Input::new(crc).le32()? != crc32_ieee(body) {
        return Err(XzError::Data);
    }
    let mut fields = Input::new(body);
    fields.byte()?;
    let flags = fields.byte()?;
    if flags & 0x3f != 0 {
        return Err(XzError::Unsupported);
    }
    let compressed = (flags & 0x40 != 0).then(|| fields.vli()).transpose()?;
    let uncompressed = (flags & 0x80 != 0).then(|| fields.vli()).transpose()?;
    if fields.vli()? != FILTER_LZMA2 || fields.vli()? != 1 || fields.byte()? > 40 {
        return Err(XzError::Unsupported);
    }
    if body[fields.pos..].iter().any(|&b| b != 0) {
        return Err(XzError::Unsupported);
    }
    Ok((len, compressed, uncompressed))
}

fn block(input: &mut Input<'_>, check: u8, dst: &mut [u8]) -> Result<(usize, Block)> {
    let (header, compressed, uncompressed) = block_header(input)?;
    let start = input.pos;
    let n = xz_dec_lzma2::decode(input, dst)?;
    let packed = input.pos - start;
    if compressed.is_some_and(|size| size != packed as u64)
        || uncompressed.is_some_and(|size| size != n as u64)
    {
        return Err(XzError::Data);
    }
    input.padding(start)?;
    let mut unpadded = header + packed;
    if check == CHECK_CRC32 {
        if input.le32()? != crc32_ieee(&dst[..n]) {
            return Err(XzError::Data);
        }
        unpadded += 4;
    }
    let sizes = Block {
        unpadded: unpadded as u64,
        uncompressed: n as u64,
    };
    Ok((n, sizes))
}

/// Checks the index against the block and returns its length in bytes.
fn index(input: &mut Input<'_>, block: &Block) -> Result<usize> {
    let start = input.pos;
    if input.byte()? != 0 {
        return Err(XzError::Unsupported);
    }
    if input.vli()? != 1 || input.vli()? != block.unpadded || input.vli()? != block.uncompressed {
        return Err(XzError::Data);
    }
    input.padding(start)?;
    let body = &input.data[start..input.pos];
    if input.le32()? != crc32_ieee(body) {
        return Err(XzError::Data);
    }
    Ok(input.pos - start)
}

fn stream_footer(input: &mut Input<'_>, check: u8, index_size: usize) -> Result<()> {
    let crc = input.le32()?;
    let body = input.take(6)?;
    let backward = Input::new(body).le32()?;
    if crc != crc32_ieee(body)
        || (u64::from(backward) + 1) * 4 != index_size as u64
        || body[4..] != [0, check]
        || input.take(FOOTER_MAGIC.len())? != FOOTER_MAGIC
        || input.pos != input.data.len()
    {
        return Err(XzError::Data);
    }
    Ok(())
}

/// Decodes the stream `src` into `dst` and returns the number of bytes written.
/// `dst` holds unspecified data after an error.
pub fn decode(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let mut input = Input::new(src);
    let check = stream_header(&mut input)?;
    let (n, sizes) = block(&mut input, check, dst)?;
    let index_size = index(&mut input, &sizes)?;
    stream_footer(&mut input, check, index_size)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{format, string::String, vec, vec::Vec};

    /// [`text`], compressed: one LZMA chunk with literals and matches.
    const TEXT: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36,
        0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3,
        0xe0, 0x06, 0x35, 0x00, 0xa4, 0x5d, 0x00, 0x36, 0x1a, 0x4a, 0x1f, 0x08,
        0xa0, 0x26, 0x03, 0x4d, 0x06, 0x9d, 0xf8, 0xb2, 0xa5, 0xac, 0xad, 0x61,
        0xa5, 0x36, 0xb6, 0x0d, 0x51, 0xfc, 0x88, 0xc7, 0xd9, 0xed, 0xdd, 0x73,
        0x05, 0xcc, 0x95, 0x94, 0x49, 0xdc, 0xae, 0x2e, 0x51, 0xa8, 0x24, 0x5a,
        0xc3, 0xd0, 0x4f, 0x77, 0x12, 0x44, 0x31, 0xc2, 0x20, 0xe1, 0xfc, 0xd4,
        0x53, 0xc6, 0x28, 0x01, 0xd1, 0x14, 0xfd, 0xae, 0x5d, 0xbd, 0x30, 0x3a,
        0x87, 0x27, 0xfd, 0x18, 0x5a, 0xb2, 0x63, 0x50, 0x1c, 0x40, 0xfd, 0xff,
        0xc2, 0x1b, 0xa8, 0x07, 0x98, 0x49, 0x19, 0xfb, 0x0f, 0xd9, 0x3f, 0x1b,
        0x3e, 0xb6, 0x7a, 0x6c, 0xda, 0xeb, 0x4c, 0x55, 0xc0, 0xaa, 0x45, 0xb5,
        0x44, 0x31, 0xf0, 0x3c, 0x8c, 0xb6, 0x53, 0x19, 0x48, 0x6a, 0x69, 0x5e,
        0x29, 0xa2, 0xfc, 0xb5, 0x77, 0x2d, 0x40, 0x0c, 0x48, 0x2b, 0xdd, 0x66,
        0xc4, 0x0d, 0x39, 0x99, 0x4c, 0x31, 0xdf, 0xd8, 0x14, 0x4c, 0xc5, 0xee,
        0x05, 0x86, 0xb4, 0xdc, 0x70, 0x18, 0x8f, 0x38, 0xb9, 0x9e, 0x3f, 0x7c,
        0x5b, 0xb5, 0xea, 0x85, 0x02, 0x8f, 0x37, 0xac, 0x14, 0xf5, 0x83, 0xc5,
        0x45, 0xad, 0xea, 0x00, 0x1f, 0xc7, 0xe6, 0x56, 0x00, 0x01, 0xbc, 0x01,
        0xb6, 0x0c, 0x00, 0x00, 0x41, 0xc6, 0x3e, 0xa2, 0x3e, 0x30, 0x0d, 0x8b,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
    ];

    /// [`noise`], compressed: one uncompressed chunk.
    const NOISE: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36,
        0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3,
        0x01, 0x00, 0x3f, 0x00, 0x26, 0x8a, 0x31, 0x16, 0x39, 0x9a, 0x3e, 0x21,
        0x41, 0x9f, 0x40, 0x1f, 0x3c, 0x97, 0x35, 0x12, 0x2c, 0x84, 0x1f, 0xf3,
        0x0f, 0x64, 0xf7, 0xce, 0xe2, 0x39, 0xc9, 0x9c, 0xad, 0x01, 0x8e, 0x5f,
        0x6d, 0xb9, 0x48, 0x15, 0x20, 0x69, 0xf0, 0xbb, 0xc3, 0x0e, 0x92, 0x59,
        0x5e, 0xa1, 0x27, 0xe7, 0xe9, 0x2e, 0xac, 0x6d, 0x6c, 0xa9, 0x29, 0xe3,
        0xdf, 0x1e, 0x96, 0x51, 0x4a, 0x81, 0xf6, 0x00, 0x9d, 0x11, 0x06, 0xdf,
        0x00, 0x01, 0x54, 0x40, 0xeb, 0x6c, 0x8d, 0x88, 0x90, 0x42, 0x99, 0x0d,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
    ];

    fn text() -> Vec<u8> {
        (0..40)
            .map(|i| format!("line {i} of the lzma2 test, line {} again\n", i % 7))
            .collect::<String>()
            .into_bytes()
    }

    fn noise() -> Vec<u8> {
        (0..64_u32)
            .map(|i| ((i * i * 31 + i * 7 + (i >> 3)) % 251).to_le_bytes()[0])
            .collect()
    }

    #[test]
    fn decodes_compressed_and_stored_chunks() {
        for (stream, plain) in [(TEXT, text()), (NOISE, noise())] {
            let mut out = vec![0; plain.len()];
            assert_eq!(decode(stream, &mut out), Ok(plain.len()));
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn refuses_short_output_truncation_and_damage() {
        let mut out = vec![0; text().len()];
        let last = out.len() - 1;
        assert_eq!(decode(TEXT, &mut out[..last]), Err(XzError::OutputFull));
        for stream in [TEXT, NOISE] {
            for len in 0..stream.len() {
                assert!(decode(&stream[..len], &mut out).is_err(), "length {len}");
            }
            // Every byte is covered by a checksum, a fixed value or a size.
            for at in 0..stream.len() {
                let mut damaged = stream.to_vec();
                damaged[at] ^= 0x10;
                assert!(decode(&damaged, &mut out).is_err(), "byte {at}");
            }
        }
    }
}
