use ctaes_rs::{Error, Padding, Pkcs7, ZeroPadding, AES_PADDING_BLOCK_SIZE};
use std::num::NonZeroU8;

fn check_overflow<P: Padding>() {
    assert!(matches!(
        P::padded_buffer_length(usize::MAX, AES_PADDING_BLOCK_SIZE),
        Err(Error::PaddedBufferTooSmall)
    ));
    let mut buffer = [0xa5; 16];
    assert!(matches!(
        P::pad(&mut buffer, usize::MAX, AES_PADDING_BLOCK_SIZE),
        Err(Error::PaddedBufferTooSmall)
    ));
    assert_eq!(buffer, [0xa5; 16]);
}

#[test]
fn padded_length_overflow_returns_errors() {
    check_overflow::<ZeroPadding>();
    check_overflow::<Pkcs7>();
    // Zero padding need not grow an already aligned buffer.
    let one = NonZeroU8::new(1).unwrap();
    assert_eq!(ZeroPadding::padded_buffer_length(usize::MAX, one).unwrap(), usize::MAX);
    assert!(matches!(
        Pkcs7::padded_buffer_length(usize::MAX, one),
        Err(Error::PaddedBufferTooSmall)
    ));
}

#[test]
fn valid_lengths_keep_padding_semantics() {
    for size in 1..=u8::MAX {
        let block_size = NonZeroU8::new(size).unwrap();
        let size = usize::from(size);
        for length in 0..=2 * size {
            let zero = ZeroPadding::padded_buffer_length(length, block_size).unwrap();
            let pkcs7 = Pkcs7::padded_buffer_length(length, block_size).unwrap();
            assert_eq!(zero % size, 0);
            assert!(zero >= length && zero - length < size);
            assert_eq!(pkcs7 % size, 0);
            assert!(pkcs7 > length && pkcs7 - length <= size);
        }
    }
}
