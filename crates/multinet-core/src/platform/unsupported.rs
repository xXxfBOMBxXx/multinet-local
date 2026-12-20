//! Platform without a dedicated backend. MultiNet Local needs Linux or Windows.

use std::{io, net::IpAddr, time::Duration};

use socket2::Socket;

use super::{BindMethod, Capabilities};
use crate::model::Interface;

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "MultiNet Local supports Linux and Windows only")
}

pub fn interfaces() -> io::Result<Vec<Interface>> {
    Err(unsupported())
}

pub fn bind_to_interface(_sock: &Socket, _index: u32, _name: &str, _ipv4: bool) -> io::Result<BindMethod> {
    Err(unsupported())
}

pub fn ping(_dest: IpAddr, _index: u32, _name: &str, _timeout: Duration) -> io::Result<Duration> {
    Err(unsupported())
}

pub fn capabilities() -> Capabilities {
    Capabilities { summary: "unsupported platform".into(), ..Default::default() }
}
