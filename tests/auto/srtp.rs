//! SRTP protection profile negotiation with configured preferences.
//!
//! The client offers its configured profiles and the server selects the first of its own
//! configured profiles that the client offered, for every protocol version.

#![cfg(feature = "rcgen")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, Error, SecurityError, SrtpProfile};

use crate::common::*;

#[derive(Debug, Clone, Copy)]
enum Version {
    Auto,
    Dtls12,
    Dtls13,
}

/// Client and server versions that negotiate with each other.
const VERSION_PAIRS: [(Version, Version); 4] = [
    (Version::Dtls12, Version::Dtls12),
    (Version::Dtls13, Version::Dtls13),
    (Version::Auto, Version::Dtls12),
    (Version::Auto, Version::Auto),
];

fn endpoint(
    version: Version,
    profiles: &[SrtpProfile],
    use_server_cookie: bool,
    now: Instant,
) -> Dtls {
    let config = Config::builder()
        .srtp_profiles(profiles)
        .use_server_cookie(use_server_cookie)
        .build()
        .expect("build config");
    let config = Arc::new(config);
    let cert = generate_self_signed_certificate().expect("generate certificate");
    match version {
        Version::Auto => Dtls::new_auto(config, cert, now),
        Version::Dtls12 => Dtls::new_12(config, cert, now),
        Version::Dtls13 => Dtls::new_13(config, cert, now),
    }
}

/// How each side of a handshake ended: with the SRTP profile it exported, or with its error.
///
/// `None` means the side was still waiting for its peer.
#[derive(Debug)]
struct Outcome {
    client: Option<Result<SrtpProfile, Error>>,
    server: Option<Result<SrtpProfile, Error>>,
}

/// One side of a handshake and how it ended so far.
struct Side {
    dtls: Dtls,
    keying_material: Option<(Vec<u8>, SrtpProfile)>,
    error: Option<Error>,
}

impl Side {
    fn done(&self) -> bool {
        self.keying_material.is_some() || self.error.is_some()
    }

    fn result(self) -> Option<Result<(Vec<u8>, SrtpProfile), Error>> {
        match (self.keying_material, self.error) {
            (_, Some(error)) => Some(Err(error)),
            (Some(exported), None) => Some(Ok(exported)),
            (None, None) => None,
        }
    }

    /// Feeds packets to this side, recording the first error and ignoring input after it.
    fn receive(&mut self, packets: &[Vec<u8>]) {
        for packet in packets {
            if self.error.is_none() {
                self.error = self.dtls.handle_packet(packet).err();
            }
        }
    }
}

/// Runs a handshake until each side exported keying material or failed.
///
/// `use_server_cookie` sets whether the server starts with a cookie exchange, and `tamper` may
/// rewrite each datagram from the server before the client receives it.
fn run(
    (client_version, server_version): (Version, Version),
    client_profiles: &[SrtpProfile],
    server_profiles: &[SrtpProfile],
    use_server_cookie: bool,
    tamper: fn(&mut Vec<u8>),
) -> Outcome {
    let mut now = Instant::now();
    let mut client = Side {
        dtls: endpoint(client_version, client_profiles, use_server_cookie, now),
        keying_material: None,
        error: None,
    };
    client.dtls.set_active(true);
    let mut server = Side {
        dtls: endpoint(server_version, server_profiles, use_server_cookie, now),
        keying_material: None,
        error: None,
    };
    server.dtls.set_active(false);

    for _ in 0..40 {
        for side in [&mut client, &mut server] {
            if side.error.is_none() {
                side.error = side.dtls.handle_timeout(now).err();
            }
        }
        // A failed side still flushes what it queued, such as an alert.
        let client_out = drain_outputs(&mut client.dtls);
        let mut server_out = drain_outputs(&mut server.dtls);
        client.keying_material = client.keying_material.take().or(client_out.keying_material);
        server.keying_material = server.keying_material.take().or(server_out.keying_material);
        server_out.packets.iter_mut().for_each(tamper);
        server.receive(&client_out.packets);
        client.receive(&server_out.packets);

        if client.done() && server.done() {
            break;
        }
        now += Duration::from_millis(10);
    }

    let client = client.result();
    let server = server.result();
    if let (Some(Ok(client_exported)), Some(Ok(server_exported))) = (&client, &server) {
        // Both sides derive the same key for the same profile.
        assert_eq!(client_exported, server_exported);
    }
    let profile = |result: Option<Result<(Vec<u8>, SrtpProfile), Error>>| {
        result.map(|exported| exported.map(|(_, profile)| profile))
    };
    Outcome {
        client: profile(client),
        server: profile(server),
    }
}

/// Runs an untampered handshake and returns the profile both sides exported.
fn negotiate(
    versions: (Version, Version),
    client_profiles: &[SrtpProfile],
    server_profiles: &[SrtpProfile],
) -> SrtpProfile {
    let outcome = run(versions, client_profiles, server_profiles, true, |_| {});
    let (Some(Ok(client)), Some(Ok(server))) = (&outcome.client, &outcome.server) else {
        panic!("{versions:?}: handshake failed: {outcome:?}");
    };
    assert_eq!(client, server);
    *client
}

/// Replaces the first occurrence of `from` in `packet` with `to`, of the same length.
fn replace(packet: &mut [u8], from: &[u8], to: &[u8]) {
    if let Some(start) = packet.windows(from.len()).position(|window| window == from) {
        packet[start..start + to.len()].copy_from_slice(to);
    }
}

#[test]
fn server_preference_wins_over_client_order() {
    for versions in VERSION_PAIRS {
        // The client prefers SHA1_80, but the server's first common profile is AES-128-GCM.
        let profile = negotiate(
            versions,
            &[
                SrtpProfile::AES128_CM_SHA1_80,
                SrtpProfile::AEAD_AES_128_GCM,
            ],
            &[SrtpProfile::AEAD_AES_256_GCM, SrtpProfile::AEAD_AES_128_GCM],
        );
        assert_eq!(profile, SrtpProfile::AEAD_AES_128_GCM, "{versions:?}");

        // A server preferring the cheapest profile gets it from a default client.
        let profile = negotiate(
            versions,
            SrtpProfile::ALL,
            &[
                SrtpProfile::AES128_CM_SHA1_80,
                SrtpProfile::AEAD_AES_128_GCM,
            ],
        );
        assert_eq!(profile, SrtpProfile::AES128_CM_SHA1_80, "{versions:?}");
    }
}

#[test]
fn client_restricts_what_a_default_server_selects() {
    for versions in VERSION_PAIRS {
        let profile = negotiate(
            versions,
            &[SrtpProfile::AES128_CM_SHA1_80],
            SrtpProfile::ALL,
        );
        assert_eq!(profile, SrtpProfile::AES128_CM_SHA1_80, "{versions:?}");
    }
}

#[test]
fn defaults_negotiate_aes_256_gcm() {
    for versions in VERSION_PAIRS {
        let profile = negotiate(versions, SrtpProfile::ALL, SrtpProfile::ALL);
        assert_eq!(profile, SrtpProfile::AEAD_AES_256_GCM, "{versions:?}");
    }
}

#[test]
fn disjoint_profiles_fail_the_handshake() {
    // Without a cookie exchange the alert is the server's first record, which an auto client
    // receives before it knows the version.
    for use_server_cookie in [true, false] {
        for versions in VERSION_PAIRS {
            let outcome = run(
                versions,
                &[SrtpProfile::AES128_CM_SHA1_80],
                &[SrtpProfile::AEAD_AES_256_GCM, SrtpProfile::AEAD_AES_128_GCM],
                use_server_cookie,
                |_| {},
            );

            // The server refuses, and its handshake_failure alert (40) ends the client too.
            let case = format!("{versions:?}, cookie {use_server_cookie}");
            assert_eq!(
                outcome.server,
                Some(Err(Error::SecurityError(
                    SecurityError::NoCommonSrtpProfile
                ))),
                "{case}"
            );
            assert_eq!(
                outcome.client,
                Some(Err(Error::SecurityError(SecurityError::FatalAlert {
                    description: 40
                }))),
                "{case}"
            );
        }
    }
}

/// The use_srtp extension a DTLS 1.2 server sends when it selects AES-256-GCM.
const SELECTS_AES_256_GCM: [u8; 9] = [0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x08, 0x00];

#[test]
fn client_rejects_a_selection_it_did_not_offer() {
    let versions = (Version::Dtls12, Version::Dtls12);
    let offered = [SrtpProfile::AEAD_AES_256_GCM, SrtpProfile::AEAD_AES_128_GCM];

    // The ServerHello is plaintext, so the client sees the rewritten selection before the
    // Finished messages could reveal the change.
    let outcome = run(versions, &offered, SrtpProfile::ALL, true, |packet| {
        let mut selects_sha1 = SELECTS_AES_256_GCM;
        selects_sha1[7] = 0x01;
        replace(packet, &SELECTS_AES_256_GCM, &selects_sha1);
    });
    assert_eq!(
        outcome.client,
        Some(Err(Error::SecurityError(
            SecurityError::ServerSelectedDisallowedSrtpProfile(SrtpProfile::AES128_CM_SHA1_80)
        )))
    );

    // An unknown profile is no selection the client can use either.
    let outcome = run(versions, &offered, SrtpProfile::ALL, true, |packet| {
        let mut selects_unknown = SELECTS_AES_256_GCM;
        selects_unknown[7] = 0x02;
        replace(packet, &SELECTS_AES_256_GCM, &selects_unknown);
    });
    assert_eq!(
        outcome.client,
        Some(Err(Error::SecurityError(
            SecurityError::ServerSentInvalidSrtpSelection
        )))
    );
}
