//! Native Android Sparse image parsing, resplitting, and raw-to-sparse streaming
//! backed by Collabora's `android-sparse-image` crate.

use std::io::{self, Read, Seek, SeekFrom};

use android_sparse_image::split::{split_image, split_raw, Split};
use android_sparse_image::{
    ChunkHeader, ChunkHeaderBytes, FileHeader, FileHeaderBytes, CHUNK_HEADER_BYTES_LEN,
    FILE_HEADER_BYTES_LEN, HEADER_MAGIC,
};

use crate::ProtoError;

/// Default sparse split threshold (128 MiB) used when the device does not
/// advertise `max-download-size` and the caller did not specify `-S`.
pub const DEFAULT_SPARSE_LIMIT: u64 = 128 * 1024 * 1024;

/// Check whether the leading bytes match the Android Sparse magic (`0xED26FF3A` LE).
pub fn is_android_sparse(header: &[u8]) -> bool {
    header.len() >= 4
        && u32::from_le_bytes([header[0], header[1], header[2], header[3]]) == HEADER_MAGIC
}

/// Inspect an Android Sparse image stream and return its [`FileHeader`] and all [`ChunkHeader`]s
/// without loading chunk payloads into memory.
pub fn parse_sparse_metadata<R: Read + Seek>(
    reader: &mut R,
) -> Result<(FileHeader, Vec<ChunkHeader>), ProtoError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| ProtoError::Io(format!("seek sparse header failed: {e}")))?;

    let mut fh_bytes: FileHeaderBytes = [0u8; FILE_HEADER_BYTES_LEN];
    reader
        .read_exact(&mut fh_bytes)
        .map_err(|e| ProtoError::Sparse(format!("failed reading sparse file header: {e}")))?;
    let header =
        FileHeader::from_bytes(&fh_bytes).map_err(|e| ProtoError::Sparse(e.to_string()))?;

    let mut chunks = Vec::with_capacity(header.chunks as usize);
    let mut ch_bytes: ChunkHeaderBytes = [0u8; CHUNK_HEADER_BYTES_LEN];
    for idx in 0..header.chunks {
        reader.read_exact(&mut ch_bytes).map_err(|e| {
            ProtoError::Sparse(format!("failed reading sparse chunk header #{idx}: {e}"))
        })?;
        let chunk = ChunkHeader::from_bytes(&ch_bytes)
            .map_err(|e| ProtoError::Sparse(format!("invalid sparse chunk #{idx}: {e}")))?;
        let data_bytes = chunk.data_size();
        if data_bytes > 0 {
            let skip = i64::try_from(data_bytes).map_err(|_| {
                ProtoError::Sparse(format!("chunk #{idx} data size overflow: {data_bytes}"))
            })?;
            reader.seek(SeekFrom::Current(skip)).map_err(|e| {
                ProtoError::Sparse(format!("failed seeking past chunk #{idx}: {e}"))
            })?;
        }
        chunks.push(chunk);
    }

    Ok((header, chunks))
}

/// Plan one or more Android Sparse [`Split`]s for an existing sparse image stream.
pub fn plan_sparse_splits<R: Read + Seek>(
    reader: &mut R,
    max_download_size: u64,
) -> Result<Vec<Split>, ProtoError> {
    let (header, chunks) = parse_sparse_metadata(reader)?;
    split_image(&header, &chunks, max_download_size)
        .map_err(|e| ProtoError::Sparse(format!("failed splitting sparse image: {e}")))
}

/// Plan Android Sparse [`Split`]s to stream a large raw image within `max_download_size`.
pub fn plan_raw_splits(raw_size: u64, max_download_size: u64) -> Result<Vec<Split>, ProtoError> {
    split_raw(raw_size, max_download_size)
        .map_err(|e| ProtoError::Sparse(format!("failed splitting raw image into sparse: {e}")))
}

/// Streaming [`Read`] adapter that emits a single [`Split`] (file header + each
/// chunk header + input bytes with zero-padding for partial final raw blocks)
/// directly from an underlying seekable input without buffering the split in RAM.
pub struct SplitReader<'a, R: Read + Seek> {
    reader: &'a mut R,
    input_len: u64,
    split: &'a Split,
    state: EmitState,
    buf: [u8; FILE_HEADER_BYTES_LEN],
    buf_pos: usize,
    buf_len: usize,
}

enum EmitState {
    FileHeader,
    ChunkHeader {
        idx: usize,
    },
    ChunkData {
        idx: usize,
        remaining: u64,
        file_pos: u64,
    },
    Done,
}

impl<'a, R: Read + Seek> SplitReader<'a, R> {
    /// Construct a new streaming reader for `split` backed by `reader` of length `input_len`.
    pub fn new(reader: &'a mut R, input_len: u64, split: &'a Split) -> Self {
        let fh = split.header.to_bytes();
        Self {
            reader,
            input_len,
            split,
            state: EmitState::FileHeader,
            buf: fh,
            buf_pos: 0,
            buf_len: FILE_HEADER_BYTES_LEN,
        }
    }
}

impl<R: Read + Seek> Read for SplitReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        loop {
            match self.state {
                EmitState::FileHeader => {
                    let avail = self.buf_len - self.buf_pos;
                    if avail > 0 {
                        let n = avail.min(out.len());
                        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
                        self.buf_pos += n;
                        return Ok(n);
                    }
                    if self.split.chunks.is_empty() {
                        self.state = EmitState::Done;
                    } else {
                        let ch = self.split.chunks[0].header.to_bytes();
                        self.buf[..CHUNK_HEADER_BYTES_LEN].copy_from_slice(&ch);
                        self.buf_pos = 0;
                        self.buf_len = CHUNK_HEADER_BYTES_LEN;
                        self.state = EmitState::ChunkHeader { idx: 0 };
                    }
                }
                EmitState::ChunkHeader { idx } => {
                    let avail = self.buf_len - self.buf_pos;
                    if avail > 0 {
                        let n = avail.min(out.len());
                        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
                        self.buf_pos += n;
                        return Ok(n);
                    }
                    let chunk = &self.split.chunks[idx];
                    if chunk.size > 0 {
                        if chunk.offset < self.input_len {
                            self.reader.seek(SeekFrom::Start(chunk.offset))?;
                        }
                        self.state = EmitState::ChunkData {
                            idx,
                            remaining: chunk.size,
                            file_pos: chunk.offset,
                        };
                    } else {
                        self.advance_chunk(idx + 1);
                    }
                }
                EmitState::ChunkData {
                    idx,
                    remaining,
                    file_pos,
                } => {
                    if remaining == 0 {
                        self.advance_chunk(idx + 1);
                        continue;
                    }
                    let want = (remaining as usize).min(out.len());
                    if file_pos >= self.input_len {
                        // Zero-pad tail when split_raw rounded final block up to 4096 bytes.
                        out[..want].fill(0);
                        self.state = EmitState::ChunkData {
                            idx,
                            remaining: remaining - want as u64,
                            file_pos: file_pos + want as u64,
                        };
                        return Ok(want);
                    }

                    let readable = ((self.input_len - file_pos) as usize).min(want);
                    let n = self.reader.read(&mut out[..readable])?;
                    if n == 0 {
                        // Unexpected early EOF: pad with zeros only if beyond input_len; else error.
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "input stream ended before declared length",
                        ));
                    }
                    self.state = EmitState::ChunkData {
                        idx,
                        remaining: remaining - n as u64,
                        file_pos: file_pos + n as u64,
                    };
                    return Ok(n);
                }
                EmitState::Done => return Ok(0),
            }
        }
    }
}

impl<R: Read + Seek> SplitReader<'_, R> {
    fn advance_chunk(&mut self, next_idx: usize) {
        if next_idx < self.split.chunks.len() {
            let ch = self.split.chunks[next_idx].header.to_bytes();
            self.buf[..CHUNK_HEADER_BYTES_LEN].copy_from_slice(&ch);
            self.buf_pos = 0;
            self.buf_len = CHUNK_HEADER_BYTES_LEN;
            self.state = EmitState::ChunkHeader { idx: next_idx };
        } else {
            self.state = EmitState::Done;
        }
    }
}

/// Build an in-memory Android Sparse image from chunks (useful in tests and fixtures).
pub fn encode_sparse_for_test(block_size: u32, chunks: &[(ChunkHeader, &[u8])]) -> Vec<u8> {
    let bs = std::num::NonZeroU32::new(block_size).expect("non-zero block size");
    let total_blocks: u32 = chunks.iter().map(|(h, _)| h.chunk_size).sum();
    let fh = FileHeader {
        block_size: bs,
        blocks: total_blocks,
        chunks: chunks.len() as u32,
        checksum: 0,
    };
    let mut out = Vec::new();
    out.extend_from_slice(&fh.to_bytes());
    for (ch, data) in chunks {
        out.extend_from_slice(&ch.to_bytes());
        out.extend_from_slice(data);
    }
    out
}
