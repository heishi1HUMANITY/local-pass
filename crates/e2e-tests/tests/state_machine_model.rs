//! Exhaustive BFS state-machine model checker mirroring `formal/LocalPassProtocol.tla`.
//!
//! Explores every reachable protocol/adversary state across pairing, Noise_KK mutual auth,
//! ReplayGuard, origin/cross-origin iframe checks, biometric approval/denial, TTL <= 5000ms,
//! and PC-side immediate zeroization, asserting safety invariants at every state.

use std::collections::{BTreeSet, HashSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Client {
    PairedPc,
    NewPc,
    UnpairedAttacker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Origin {
    BankHttps,
    PhishHttps,
    HttpInsecure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RequestMsg {
    client: Client,
    req_id: u8,
    origin: Origin,
    top_origin: Origin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PcSessionState {
    Idle,
    AwaitingPhone,
    FillingDom { ttl_ms: u32 },
    Zeroized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Pairing {
    client: Client,
    pc_confirmed: bool,
    phone_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ModelState {
    pc_state: PcSessionState,
    phone_vault_locked: bool,
    seen_req_ids: BTreeSet<u8>,
    pending_at_phone: Option<RequestMsg>,
    pending_approval_id: Option<u8>,
    pairing: Option<Pairing>,
    newly_paired: Option<(Client, bool, bool)>,
    last_observed_msg: Option<RequestMsg>,
    delivered_once: bool,
    last_delivery_biometric_approved: bool,
    last_delivery_origin: Option<Origin>,
    last_delivery_ttl_ms: Option<u32>,
    pc_disk_secret_count: u8,
}

impl ModelState {
    fn initial() -> Self {
        Self {
            pc_state: PcSessionState::Idle,
            phone_vault_locked: true,
            seen_req_ids: BTreeSet::new(),
            pending_at_phone: None,
            pending_approval_id: None,
            pairing: None,
            newly_paired: None,
            last_observed_msg: None,
            delivered_once: false,
            last_delivery_biometric_approved: false,
            last_delivery_origin: None,
            last_delivery_ttl_ms: None,
            pc_disk_secret_count: 0,
        }
    }

    fn can_request(&self, client: Client) -> bool {
        client == Client::PairedPc
            || self
                .newly_paired
                .is_some_and(|(paired, _, _)| client == paired)
    }

    fn assert_invariants(&self) {
        if let Some((client, pc, phone)) = self.newly_paired {
            assert_eq!(
                client,
                Client::NewPc,
                "Only the client with matching displayed SAS can pair"
            );
            assert!(
                pc && phone,
                "Both sides must confirm SAS before trust is saved"
            );
        }
        assert_eq!(
            self.pending_approval_id,
            self.pending_at_phone.map(|pending| pending.req_id)
        );
        assert_eq!(
            self.pc_disk_secret_count, 0,
            "PC disk must never persist secrets"
        );
        assert!(
            self.phone_vault_locked,
            "Vault DEK must not stay unlocked in persistent state"
        );

        if let Some(req) = self.pending_at_phone {
            assert!(
                self.can_request(req.client),
                "Unpaired client bypassed Noise_KK"
            );
            assert_eq!(
                req.origin, req.top_origin,
                "Cross-origin iframe reached approval gate"
            );
            assert_ne!(
                req.origin,
                Origin::HttpInsecure,
                "Non-HTTPS reached approval gate"
            );
        }

        if self.delivered_once {
            assert!(
                self.last_delivery_biometric_approved,
                "Credential released without biometric approval"
            );
            assert_eq!(
                self.last_delivery_origin,
                Some(Origin::BankHttps),
                "Phishing or non-vault origin released"
            );
            let ttl = self.last_delivery_ttl_ms.expect("ttl recorded");
            assert!(ttl <= 5000, "Credential TTL exceeded 5000ms bound");
        }
    }
}

fn is_valid_client_origin(origin: Origin) -> bool {
    origin != Origin::HttpInsecure
}

fn in_phone_vault(origin: Origin) -> bool {
    origin == Origin::BankHttps
}

#[test]
fn exhaustive_state_machine_safety_and_liveness() {
    let init = ModelState::initial();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut reached_delivered = false;
    let mut reached_zeroized = false;
    let mut rejected_replay_or_phish = false;

    let mut reached_confirmed_pair = false;
    let mut rejected_concurrent_fill = false;
    let all_clients = [Client::PairedPc, Client::NewPc, Client::UnpairedAttacker];
    let all_origins = [Origin::BankHttps, Origin::PhishHttps, Origin::HttpInsecure];
    let req_ids = [1u8, 2u8];

    while let Some(state) = queue.pop_front() {
        state.assert_invariants();

        if matches!(state.pc_state, PcSessionState::FillingDom { .. }) {
            reached_delivered = true;
        }
        if state.pc_state == PcSessionState::Zeroized {
            reached_zeroized = true;
        }

        let mut push = |next: ModelState| {
            next.assert_invariants();
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        };

        if state.newly_paired.is_some() {
            reached_confirmed_pair = true;
        }
        if let Some(pairing) = state.pairing {
            let mut rejected = state.clone();
            rejected.pairing = None;
            push(rejected);
            if !pairing.phone_confirmed {
                let mut next = state.clone();
                next.pairing = Some(Pairing {
                    phone_confirmed: true,
                    ..pairing
                });
                push(next);
            }
            if !pairing.pc_confirmed && pairing.client == Client::NewPc {
                let mut next = state.clone();
                next.pairing = Some(Pairing {
                    pc_confirmed: true,
                    ..pairing
                });
                push(next);
            }
            if pairing.pc_confirmed && pairing.phone_confirmed {
                let mut next = state.clone();
                next.pairing = None;
                next.newly_paired = Some((
                    pairing.client,
                    pairing.pc_confirmed,
                    pairing.phone_confirmed,
                ));
                push(next);
            }
        } else {
            for client in [Client::NewPc, Client::UnpairedAttacker] {
                if !state.can_request(client) {
                    let mut next = state.clone();
                    next.pairing = Some(Pairing {
                        client,
                        pc_confirmed: false,
                        phone_confirmed: false,
                    });
                    push(next);
                }
            }
        }

        // Transition 1: PC / Adversary sends a FillRequest
        if state.pc_state == PcSessionState::Idle || state.pending_at_phone.is_some() {
            for &client in &all_clients {
                for &req_id in &req_ids {
                    for &origin in &all_origins {
                        for &top_origin in &all_origins {
                            let msg = RequestMsg {
                                client,
                                req_id,
                                origin,
                                top_origin,
                            };
                            let mut next = state.clone();
                            next.last_observed_msg = Some(msg);

                            let accepted_by_gate = state.can_request(client)
                                && is_valid_client_origin(origin)
                                && origin == top_origin
                                && !state.seen_req_ids.contains(&req_id);

                            if state.pending_at_phone.is_some() {
                                rejected_concurrent_fill = true;
                                assert_eq!(next.pending_at_phone, state.pending_at_phone);
                            } else if accepted_by_gate {
                                next.seen_req_ids.insert(req_id);
                                next.pending_at_phone = Some(msg);
                                next.pending_approval_id = Some(msg.req_id);
                                next.pc_state = PcSessionState::AwaitingPhone;
                            } else {
                                rejected_replay_or_phish = true;
                            }
                            push(next);
                        }
                    }
                }
            }
        }

        // Transition 2: Dolev-Yao network replays the last observed message
        if state.pending_at_phone.is_none() {
            if let Some(msg) = state.last_observed_msg {
                let accepted = state.can_request(msg.client)
                    && is_valid_client_origin(msg.origin)
                    && msg.origin == msg.top_origin
                    && !state.seen_req_ids.contains(&msg.req_id);
                if !accepted {
                    rejected_replay_or_phish = true;
                } else {
                    let mut next = state.clone();
                    next.seen_req_ids.insert(msg.req_id);
                    next.pending_at_phone = Some(msg);
                    next.pending_approval_id = Some(msg.req_id);
                    push(next);
                }
            }
        }

        // Transition 3: Phone Approval Gate Deny (or biometric cancelled)
        if state.pending_at_phone.is_some() {
            let mut next = state.clone();
            next.pending_at_phone = None;
            next.pending_approval_id = None;
            if next.pc_state == PcSessionState::AwaitingPhone {
                next.pc_state = PcSessionState::Idle;
            }
            push(next);
        }

        // Transition 4: Phone BiometricPrompt CryptoObject Approve
        if let Some(req) = state.pending_at_phone {
            let mut next = state.clone();
            next.pending_at_phone = None;
            next.pending_approval_id = None;
            if in_phone_vault(req.origin) {
                next.delivered_once = true;
                next.last_delivery_biometric_approved = true;
                next.last_delivery_origin = Some(req.origin);
                next.last_delivery_ttl_ms = Some(5000);
                if next.pc_state == PcSessionState::AwaitingPhone {
                    next.pc_state = PcSessionState::FillingDom { ttl_ms: 5000 };
                }
            } else {
                rejected_replay_or_phish = true;
                if next.pc_state == PcSessionState::AwaitingPhone {
                    next.pc_state = PcSessionState::Idle;
                }
            }
            push(next);
        }

        // Transition 5: PC injects into DOM and zeroizes ephemeral memory
        if matches!(state.pc_state, PcSessionState::FillingDom { .. }) {
            let mut next = state.clone();
            next.pc_state = PcSessionState::Zeroized;
            push(next);
        }

        // Transition 6: Reset to Idle after Zeroized
        if state.pc_state == PcSessionState::Zeroized {
            let mut next = state.clone();
            next.pc_state = PcSessionState::Idle;
            push(next);
        }
    }

    assert!(visited.len() > 20, "explored {} states", visited.len());
    assert!(reached_delivered, "must reach FillingDom state");
    assert!(reached_confirmed_pair);
    assert!(rejected_concurrent_fill);
    assert!(reached_zeroized, "must reach Zeroized state");
    assert!(
        rejected_replay_or_phish,
        "must exercise adversary rejection paths"
    );
}
