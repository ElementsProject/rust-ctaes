// Copyright (c) 2023 Blockstream
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

use thiserror::Error;

/// The errors that can be encountered using this crate
#[derive(Debug, Clone, Error)]
pub enum Error {
    #[error("Key must be '{0}' bytes long")]
    KeyIncorrectLength(usize),
    #[error("IV must be 16 bytes long")]
    IvIncorrectLength,
    #[error("Buffer not multiple of block size")]
    NonBlockSizeAlignedBuffer,
    #[error("Output buffer is not big enough to hold the result of processing input")]
    InsufficientBufferSize,
    #[error("Buffer not large enough to accommodate padded buffer")]
    PaddedBufferTooSmall,
    #[error("Invalid PKCS7 padding")]
    InvalidPadding,
    #[error("Buffer to unpad is empty")]
    UnpadBufferEmpty,
}
