use ctaes_rs::{Padding, Pkcs7, ZeroPadding};

#[test]
fn zero_padding_unpad_empty_returns_error() {
    assert!(ZeroPadding::unpad(&[]).is_err());
}

#[test]
fn zero_padding_unpad_boundaries() {
    for length in 1..=32 {
        let mut buffer = vec![0; length];
        assert_eq!(ZeroPadding::unpad(&buffer).unwrap(), &[]);

        // Preserve the last nonzero byte at every possible position,
        // including the first byte and a buffer with no trailing padding.
        for position in 0..length {
            buffer[position] = 0x42;
            assert_eq!(ZeroPadding::unpad(&buffer).unwrap(), &buffer[..position + 1]);
            buffer[position] = 0;
        }
    }
}

#[test]
fn pkcs7_rejects_corrupted_padding_bytes() {
    for padding in 2..=16 {
        let mut buffer = [0x42; 32];
        buffer[32 - padding..].fill(padding as u8);
        for position in 32 - padding..31 {
            let mut corrupted = buffer;
            corrupted[position] ^= 0x01;
            assert!(Pkcs7::unpad(&corrupted).is_err());
        }
    }
}

#[test]
fn pkcs7_rejects_padding_longer_than_aes_block() {
    assert!(Pkcs7::unpad(&[32; 32]).is_err());
    // Matching suffix bytes must not bypass the AES padding-length limit.
    for padding in 17..=255 {
        let mut buffer = [0x42; 256];
        buffer[256 - padding..].fill(padding as u8);
        assert!(Pkcs7::unpad(&buffer).is_err());
    }
}

#[test]
fn pkcs7_rejects_misaligned_buffers() {
    for length in 1..32 {
        if length % 16 != 0 {
            assert!(Pkcs7::unpad(&vec![1; length]).is_err());
        }
    }
    assert_eq!(Pkcs7::unpad(&[16; 16]).unwrap(), &[]);
}

#[test]
fn pkcs7_accepts_valid_padding() {
    for padding in 1..=16 {
        let mut buffer = [0xaa; 32];
        buffer[32 - padding..].fill(padding as u8);
        assert_eq!(Pkcs7::unpad(&buffer).unwrap(), &buffer[..32 - padding]);
    }
}
