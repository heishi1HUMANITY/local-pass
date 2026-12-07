use localpass_core::noise::{
    StaticKeypair, NOISE_PAIR_PATTERN, NOISE_SESS_PATTERN, PAIR_PROLOGUE, SAVE_PROLOGUE,
    SESS_PROLOGUE,
};
use serde_json::{json, Value};
use snow::{Builder, TransportState};

// Public test inputs used only for the deterministic interoperability fixture.
const PHONE_STATIC: [u8; 32] = [0x11; 32];
const PC_STATIC: [u8; 32] = [0x22; 32];
const PHONE_EPHEMERAL: [u8; 32] = [0x33; 32];
const PC_EPHEMERAL: [u8; 32] = [0x44; 32];

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut encoded = String::new();
    for byte in bytes {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}

fn transport_frames(sender: &mut TransportState, receiver: &mut TransportState) -> Vec<Value> {
    [b"first frame".as_slice(), b"second frame".as_slice()]
        .into_iter()
        .map(|payload| {
            let mut ciphertext = [0; 64];
            let len = sender.write_message(payload, &mut ciphertext).unwrap();
            let mut decrypted = [0; 64];
            let plaintext_len = receiver
                .read_message(&ciphertext[..len], &mut decrypted)
                .unwrap();
            assert_eq!(&decrypted[..plaintext_len], payload);
            json!({
                "payload_hex": hex(payload),
                "ciphertext_hex": hex(&ciphertext[..len]),
            })
        })
        .collect()
}

fn reference(pattern: &str, prologue: &[u8], phone_initiates: bool) -> Value {
    let phone = StaticKeypair::from_private(PHONE_STATIC).unwrap();
    let pc = StaticKeypair::from_private(PC_STATIC).unwrap();
    let (initiator_key, responder_key, initiator_ephemeral, responder_ephemeral) =
        if phone_initiates {
            (&phone, &pc, &PHONE_EPHEMERAL, &PC_EPHEMERAL)
        } else {
            (&pc, &phone, &PC_EPHEMERAL, &PHONE_EPHEMERAL)
        };

    let mut initiator = Builder::new(pattern.parse().unwrap())
        .prologue(prologue)
        .local_private_key(initiator_key.private_bytes())
        .remote_public_key(responder_key.public_bytes())
        .fixed_ephemeral_key_for_testing_only(initiator_ephemeral)
        .build_initiator()
        .unwrap();

    let mut responder = Builder::new(pattern.parse().unwrap())
        .prologue(prologue)
        .local_private_key(responder_key.private_bytes())
        .fixed_ephemeral_key_for_testing_only(responder_ephemeral);
    if !phone_initiates {
        responder = responder.remote_public_key(initiator_key.public_bytes());
    }
    let mut responder = responder.build_responder().unwrap();

    let mut message = [0; 256];
    let mut payload = [0; 64];
    let len = initiator.write_message(b"", &mut message).unwrap();
    let first_handshake = hex(&message[..len]);
    assert_eq!(
        responder
            .read_message(&message[..len], &mut payload)
            .unwrap(),
        0
    );
    let len = responder.write_message(b"", &mut message).unwrap();
    let second_handshake = hex(&message[..len]);
    assert_eq!(
        initiator
            .read_message(&message[..len], &mut payload)
            .unwrap(),
        0
    );

    let mut initiator = initiator.into_transport_mode().unwrap();
    let mut responder = responder.into_transport_mode().unwrap();
    let (phone, pc) = if phone_initiates {
        (&mut initiator, &mut responder)
    } else {
        (&mut responder, &mut initiator)
    };

    json!({
        "first_handshake_hex": first_handshake,
        "second_handshake_hex": second_handshake,
        "phone_to_pc": transport_frames(phone, pc),
        "pc_to_phone": transport_frames(pc, phone),
    })
}

#[test]
fn noise_transport_vectors_match_rust_snow() {
    let actual = json!({
        "phone_static_hex": hex(&PHONE_STATIC),
        "pc_static_hex": hex(&PC_STATIC),
        "phone_ephemeral_hex": hex(&PHONE_EPHEMERAL),
        "pc_ephemeral_hex": hex(&PC_EPHEMERAL),
        "ik_pair": reference(NOISE_PAIR_PATTERN, PAIR_PROLOGUE, true),
        "kk_session": reference(NOISE_SESS_PATTERN, SESS_PROLOGUE, false),
        "kk_save": reference(NOISE_SESS_PATTERN, SAVE_PROLOGUE, false),
    });
    let fixture = include_str!("../../../spec/noise-transport-vectors.json");
    assert_eq!(serde_json::from_str::<Value>(fixture).unwrap(), actual);
}
