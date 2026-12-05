pub mod context;
pub mod delegation;
pub mod forwarder;
pub mod iterator;
pub mod metrics;
pub mod recursive;
pub mod transport;

pub use recursive::Resolver;

use crate::protocol::edns::{self, EdnsOpt};

/// Build the OPT we attach to outbound queries. Payload size comes from
/// the shared runtime so operators can retune without caring whether the
/// number affects the listener, the resolver, or both. `dnssec_ok` is set
/// only when this resolver validates: asking for DNSSEC data we don't
/// verify just inflates answers (and invites mis-trusted data). No options
/// yet; ECS / cookies land in later sub-phases of #75.
pub(crate) fn outbound_query_edns(dnssec_ok: bool) -> EdnsOpt {
    EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: 0,
        version: 0,
        dnssec_ok,
        z: 0,
        options: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_edns_matches_runtime() {
        let opt = outbound_query_edns(false);
        assert_eq!(opt.udp_payload_size, edns::runtime().udp_payload_size);
        assert_eq!(opt.version, 0);
        assert!(opt.options.is_empty());
    }

    #[test]
    fn outbound_do_follows_validation() {
        assert!(
            !outbound_query_edns(false).dnssec_ok,
            "DO must stay false when the resolver does not validate"
        );
        assert!(outbound_query_edns(true).dnssec_ok);
    }

    #[test]
    fn release_config_never_sends_do() {
        // Validation is gated off in release builds (Phase 0 guard), so a
        // resolver built from any accepted config must not ask for DNSSEC
        // data upstream.
        let validating = crate::config::ResolverConfig::default().dnssec;
        assert!(!transport::QueryFlags::iterative(validating).dnssec_ok);
        assert!(!transport::QueryFlags::forwarded(validating).dnssec_ok);
    }
}
