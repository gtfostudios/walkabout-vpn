// walkabout-vpn: standalone non-destructive WireGuard control daemon library.

pub mod api;
pub mod auth;
pub mod config;
pub mod config_file;
pub mod paused;
pub mod routing;
pub mod server;
pub mod upstream;
pub mod validate;
pub mod wireguard;

#[cfg(windows)]
pub mod windows_service;

#[cfg(test)]
mod integration_tests;
