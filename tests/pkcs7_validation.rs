use ctaes_rs::{Error, Padding, Pkcs7, AES_PADDING_BLOCK_SIZE};
use std::num::NonZeroU8;

fn assert_invalid_padding(result: Result<&[u8], Error>) {
    assert!(
        matches!(result, Err(Error::InvalidPadding)),
        "expected InvalidPadding, got {result:?}"
    );
}

fn assert_misaligned(result: Result<&[u8], Error>) {
    assert!(
        matches!(result, Err(Error::NonBlockSizeAlignedBuffer)),
        "expected NonBlockSizeAlignedBuffer, got {result:?}"
    );
}

fn assert_empty(result: Result<&[u8], Error>) {
    assert!(
        matches!(result, Err(Error::UnpadBufferEmpty)),
        "expected UnpadBufferEmpty, got {result:?}"
    );
}

#[test]
fn aes_padding_lengths_and_corrupted_suffixes() {
    for padding in 1..=16 {
        let mut buffer = [0x42; 32];
        buffer[32 - padding..].fill(padding as u8);
        assert_eq!(
            Pkcs7::unpad_with_block_size(&buffer, AES_PADDING_BLOCK_SIZE).unwrap(),
            &buffer[..32 - padding]
        );
        assert_eq!(Pkcs7::unpad(&buffer).unwrap(), &buffer[..32 - padding]);

        // Corrupt each claimed padding byte except the length byte. A changed
        // length byte can describe a different, legitimately valid suffix.
        for position in 32 - padding..31 {
            for replacement in 0..=255u8 {
                if replacement == padding as u8 {
                    continue;
                }
                let mut corrupted = buffer;
                corrupted[position] = replacement;
                assert_invalid_padding(Pkcs7::unpad_with_block_size(
                    &corrupted,
                    AES_PADDING_BLOCK_SIZE,
                ));
                assert_invalid_padding(Pkcs7::unpad(&corrupted));
            }
        }
    }
}

#[test]
fn invalid_lengths_and_padding_values() {
    assert_empty(Pkcs7::unpad(&[]));
    assert_empty(Pkcs7::unpad_with_block_size(&[], AES_PADDING_BLOCK_SIZE));

    // Alignment is checked before padding bytes, so short buffers return
    // NonBlockSizeAlignedBuffer regardless of their byte values.
    assert_misaligned(Pkcs7::unpad(&[0]));
    assert_misaligned(Pkcs7::unpad(&[2]));
    for length in 1..32 {
        if length % 16 != 0 {
            assert_misaligned(Pkcs7::unpad_with_block_size(
                &vec![1; length],
                AES_PADDING_BLOCK_SIZE,
            ));
        }
    }

    for last in 0..=255u8 {
        if last == 0 || last > 16 {
            let mut buffer = [0; 32];
            buffer[31] = last;
            assert_invalid_padding(Pkcs7::unpad_with_block_size(&buffer, AES_PADDING_BLOCK_SIZE));
        }
    }
    // Even a matching suffix is invalid when it exceeds the AES block size.
    assert_invalid_padding(Pkcs7::unpad_with_block_size(&[32; 32], AES_PADDING_BLOCK_SIZE));
}

#[test]
fn generic_block_sizes_and_full_padding_blocks() {
    // 1..=255 covers every block size representable by NonZeroU8.
    for size in 1..=u8::MAX {
        let block_size = NonZeroU8::new(size).unwrap();
        let len = usize::from(size);
        let mut buffer = vec![0x42; 2 * len];
        Pkcs7::pad(&mut buffer, len, block_size).unwrap();
        assert_eq!(Pkcs7::unpad_with_block_size(&buffer, block_size).unwrap(), &buffer[..len]);
        if size == 16 {
            assert_eq!(Pkcs7::unpad(&buffer).unwrap(), &buffer[..len]);
        }
        assert_eq!(Pkcs7::unpad_with_block_size(&buffer[len..], block_size).unwrap(), &[]);
    }
}

#[test]
fn maximum_padding_checks_entire_suffix() {
    // 255 is the largest block size NonZeroU8 can represent.
    let max_block_size = NonZeroU8::new(u8::MAX).unwrap();
    let mut buffer = [0x42; 510];
    buffer[255..].fill(255);
    for position in 255..509 {
        buffer[position] = 0;
        assert_invalid_padding(Pkcs7::unpad_with_block_size(&buffer, max_block_size));
        buffer[position] = 255;
    }
}

#[test]
fn data_before_padding_is_preserved() {
    // Padding validates only the suffix, not the authenticity or meaning of data.
    for padding in 1..=16 {
        let mut buffer = [0; 32];
        buffer[32 - padding..].fill(padding as u8);
        for value in 0..=255u8 {
            buffer[31 - padding] = value;
            assert_eq!(Pkcs7::unpad(&buffer).unwrap(), &buffer[..32 - padding]);
            assert_eq!(
                Pkcs7::unpad_with_block_size(&buffer, AES_PADDING_BLOCK_SIZE).unwrap(),
                &buffer[..32 - padding]
            );
        }
    }
}

#[test]
fn default_unpad_rejects_padding_larger_than_aes_block() {
    assert_invalid_padding(Pkcs7::unpad(&[32; 32]));
    // Matching suffix bytes must not bypass the AES padding-length limit.
    for padding in 17..=255 {
        let mut buffer = [0x42; 256];
        buffer[256 - padding..].fill(padding as u8);
        assert_invalid_padding(Pkcs7::unpad(&buffer));
    }
}

#[test]
fn default_unpad_requires_aes_block_alignment() {
    for length in 1..32 {
        if length % 16 != 0 {
            assert_misaligned(Pkcs7::unpad(&vec![1; length]));
        }
    }
    assert_eq!(Pkcs7::unpad(&[16; 16]).unwrap(), &[]);
}
