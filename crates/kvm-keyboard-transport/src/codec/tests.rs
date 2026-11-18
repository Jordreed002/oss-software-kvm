use super::*;

const ROUTE: WireRouteId = [0x32; 16];
const LINK: LinkId = [0x73; 32];
const BINDING: Binding = Binding {
    route: ROUTE,
    link: LINK,
};
const NONCE: Nonce = [0x83; 16];
const PROOF: Proof = [0x97; 32];
const SEQ: u64 = 0x0102_0304_0506_0708;
const NUMBER: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];

fn fixtures() -> [(Role, FrameV1, Vec<u8>); 9] {
    let key = HidKey::from_usage(0xe4).unwrap();
    let challenge = Challenge {
        seq: SEQ,
        nonce: NONCE,
    };
    let source = Role::Source;
    let receiver = Role::Receiver;

    [
        (
            source,
            FrameV1::Offer(Offer {
                source: [0x13; 32],
                receiver: [0x27; 32],
                route: ROUTE,
            }),
            [&[0, 80, 1, 1, 1, 0][..], &[0x13; 32], &[0x27; 32], &ROUTE].concat(),
        ),
        (
            receiver,
            FrameV1::Ready(ROUTE, NONCE, PROOF),
            [&[0, 64, 1, 2, 2, 0][..], &ROUTE, &NONCE, &PROOF].concat(),
        ),
        (
            source,
            FrameV1::Start(BINDING, PROOF),
            [&[0, 80, 1, 3, 1, 0][..], &ROUTE, &LINK, &PROOF].concat(),
        ),
        (
            source,
            FrameV1::Key(BINDING, SEQ, key, Transition::Up),
            [
                &[0, 59, 1, 4, 1, 0][..],
                &ROUTE,
                &LINK,
                NUMBER,
                &[0, 0xe4, 1],
            ]
            .concat(),
        ),
        (
            receiver,
            FrameV1::Challenge(BINDING, challenge),
            [&[0, 72, 1, 5, 2, 0][..], &ROUTE, &LINK, NUMBER, &NONCE].concat(),
        ),
        (
            source,
            FrameV1::Reply(BINDING, challenge),
            [&[0, 72, 1, 6, 1, 0][..], &ROUTE, &LINK, NUMBER, &NONCE].concat(),
        ),
        (
            source,
            FrameV1::SourceStop(BINDING, SEQ, true),
            [&[0, 57, 1, 7, 1, 0][..], &ROUTE, &LINK, NUMBER, &[1]].concat(),
        ),
        (
            receiver,
            FrameV1::ReceiverStop(BINDING, false),
            [&[0, 49, 1, 8, 2, 0][..], &ROUTE, &LINK, &[0]].concat(),
        ),
        (
            receiver,
            FrameV1::Terminal(BINDING, SEQ, true, false),
            [&[0, 58, 1, 9, 2, 0][..], &ROUTE, &LINK, NUMBER, &[1, 0]].concat(),
        ),
    ]
}

fn feed(
    decoder: &mut FrameDecoder,
    mut bytes: &[u8],
    output: &mut Vec<FrameV1>,
) -> Result<(), DecodeError> {
    while !bytes.is_empty() {
        let spare = decoder.spare();
        if spare.is_empty() {
            return Err(DecodeError::Header);
        }
        let count = bytes.len().min(spare.len());
        spare[..count].copy_from_slice(&bytes[..count]);
        bytes = &bytes[count..];
        if let Some(frame) = decoder.advance(count)? {
            output.push(frame);
        }
    }
    Ok(())
}

#[test]
fn nine_exact_frames_split_at_every_byte_and_coalesced_by_sender() {
    let fixtures = fixtures();
    for (role, frame, bytes) in &fixtures {
        assert!(
            frame.encode(*role).bytes() == bytes,
            "encoded frame fixture differs"
        );
        for cut in 0..=bytes.len() {
            let mut decoder = FrameDecoder::new(*role);
            let mut result = Vec::new();
            feed(&mut decoder, &bytes[..cut], &mut result).unwrap();
            assert_eq!(decoder.is_partial(), cut > 0 && cut < bytes.len());
            feed(&mut decoder, &bytes[cut..], &mut result).unwrap();
            assert_eq!(result, [*frame]);
            assert_eq!(decoder.eof(), Ok(()));
        }
    }
    for role in [Role::Source, Role::Receiver] {
        let expected: Vec<_> = fixtures
            .iter()
            .filter(|entry| entry.0 == role)
            .map(|entry| entry.1)
            .collect();
        let bytes: Vec<_> = fixtures
            .iter()
            .filter(|entry| entry.0 == role)
            .flat_map(|entry| &entry.2)
            .copied()
            .collect();
        let mut result = Vec::new();
        feed(&mut FrameDecoder::new(role), &bytes, &mut result).unwrap();
        assert_eq!(result, expected);
    }
}

#[test]
fn malformed_headers_fault_on_header_alone_and_do_not_resynchronize() {
    let fixtures = fixtures();
    let good = &fixtures[0].2;
    for header in [
        [4, 1, 1, 1, 1, 0],
        [4, 0, 1, 1, 1, 0],
        [0, 79, 1, 1, 1, 0],
        [0, 80, 2, 1, 1, 0],
        [0, 80, 1, 255, 1, 0],
        [0, 80, 1, 1, 2, 0],
        [0, 80, 1, 1, 3, 0],
        [0, 80, 1, 1, 1, 1],
        [0, 64, 1, 2, 1, 0],
    ] {
        let mut decoder = FrameDecoder::new(Role::Source);
        let mut result = Vec::new();
        assert_eq!(
            feed(&mut decoder, &header, &mut result),
            Err(DecodeError::Header)
        );
        assert_eq!(
            feed(&mut decoder, good, &mut result),
            Err(DecodeError::Header)
        );
        assert_eq!(result.len(), 0);
    }
}

#[test]
fn malformed_values_and_every_truncated_fixture_fault() {
    let fixtures = fixtures();
    for (index, offset, bytes) in [
        (0, 70, &[0; 16][..]),   // route
        (1, 22, &[0; 16][..]),   // Ready nonce
        (3, 54, &[0; 8][..]),    // key sequence
        (3, 62, &[0, 0][..]),    // reserved usage
        (3, 62, &[0, 0x48][..]), // capture-only Pause
        (3, 64, &[2][..]),       // transition
        (4, 62, &[0; 16][..]),   // challenge nonce
        (5, 54, &[0; 8][..]),    // reply sequence
        (6, 62, &[2][..]),       // SourceStop safety
        (7, 54, &[2][..]),       // ReceiverStop safety
        (8, 62, &[2][..]),       // cleanup
        (8, 63, &[2][..]),       // Terminal safety
    ] {
        let (role, _, fixture) = &fixtures[index];
        let mut invalid = fixture.clone();
        invalid[offset..offset + bytes.len()].copy_from_slice(bytes);
        assert_eq!(
            feed(&mut FrameDecoder::new(*role), &invalid, &mut Vec::new()),
            Err(DecodeError::Value)
        );
    }
    for (role, _, bytes) in &fixtures {
        for cut in 1..bytes.len() {
            let mut decoder = FrameDecoder::new(*role);
            let mut result = Vec::new();
            feed(&mut decoder, &bytes[..cut], &mut result).unwrap();
            assert_eq!(decoder.eof(), Err(DecodeError::Truncated));
            assert_eq!(result.len(), 0);
        }
    }
}

#[test]
fn debug_keeps_wire_payloads_redacted() {
    for (role, frame, _) in fixtures() {
        assert!(
            format!("{frame:?}") == "FrameV1([REDACTED])",
            "frame redaction changed"
        );
        assert!(
            format!("{:?}", frame.encode(role)) == "Encoded([REDACTED])",
            "encoding redaction changed"
        );
    }
    assert!(
        format!("{BINDING:?}") == "Binding([REDACTED])",
        "binding redaction changed"
    );
}
