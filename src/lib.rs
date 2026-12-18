// Syndicate Liaison client: the machine key, the signed REST client and the
// loopback-safe HTTP transport. The server side it talks to is the Liaison
// routes of www.koronasyndicate.com.

pub mod check;
pub mod client;
pub mod daemon;
pub mod egress;
pub mod env;
pub mod floor;
pub mod http;
pub mod netlink;
pub mod report;
pub mod sign;
pub mod state;
pub mod wire;
