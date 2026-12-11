//! UDP transports ([`udp::UdpClient`], [`shared::SharedUdpTransport`]) and concurrent request dispatch ([`dispatcher::RetryPolicy`]).

pub mod dispatcher;
pub mod shared;
pub mod udp;
