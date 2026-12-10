//! Byte-stream transports to a target.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// A bidirectional byte stream with read timeouts.
pub trait Transport: Send {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()>;
    /// Read what is available, waiting at most `timeout`. `Ok(0)` means the timeout expired.
    fn read_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
    /// A second handle to the same stream (for a background reader).
    fn try_clone(&self) -> io::Result<Box<dyn Transport>>;
    fn describe(&self) -> String;
}

/// Where to connect, parsed from a string:
///
/// * `tcp:HOST:PORT` or `HOST:PORT` — e.g. gdbserver, QEMU `-s` (`localhost:1234`), OpenOCD (`:3333`)
/// * `serial:PATH[@BAUD]` or a device path (`/dev/ttyUSB0@115200`, `COM3`) — UART or a
///   Black Magic Probe's GDB port. The default baud rate is 115200.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp { host: String, port: u16 },
    Serial { path: String, baud: u32 },
}

impl Endpoint {
    pub fn parse(s: &str) -> Result<Endpoint, String> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("serial:") {
            return Ok(Self::serial(rest));
        }
        let rest = s.strip_prefix("tcp:").unwrap_or(s);
        let looks_serial = rest.starts_with('/') || rest.to_ascii_uppercase().starts_with("COM");
        if !looks_serial && let Some((host, port)) = rest.rsplit_once(':') {
            let port = port.parse().map_err(|_| format!("bad port in `{s}`"))?;
            let host = if host.is_empty() { "127.0.0.1" } else { host };
            return Ok(Endpoint::Tcp {
                host: host.into(),
                port,
            });
        }
        if looks_serial {
            return Ok(Self::serial(rest));
        }
        Err(format!(
            "cannot parse endpoint `{s}` (use HOST:PORT or serial:PATH@BAUD)"
        ))
    }

    fn serial(s: &str) -> Endpoint {
        match s.rsplit_once('@') {
            Some((p, b)) if b.parse::<u32>().is_ok() => Endpoint::Serial {
                path: p.into(),
                baud: b.parse().unwrap(),
            },
            _ => Endpoint::Serial {
                path: s.into(),
                baud: 115_200,
            },
        }
    }

    pub fn open(&self) -> io::Result<Box<dyn Transport>> {
        match self {
            Endpoint::Tcp { host, port } => {
                let s = TcpStream::connect((host.as_str(), *port))?;
                s.set_nodelay(true)?;
                Ok(Box::new(Tcp(s)))
            }
            Endpoint::Serial { path, baud } => {
                let p = serialport::new(path, *baud)
                    .timeout(Duration::from_millis(50))
                    .open()
                    .map_err(io::Error::other)?;
                Ok(Box::new(Serial {
                    port: p,
                    name: format!("{path}@{baud}"),
                }))
            }
        }
    }
}

fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

struct Tcp(TcpStream);

impl Transport for Tcp {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)
    }
    fn read_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        match self.0.read(buf) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed",
            )),
            Ok(n) => Ok(n),
            Err(e) if timed_out(&e) => Ok(0),
            Err(e) => Err(e),
        }
    }
    fn try_clone(&self) -> io::Result<Box<dyn Transport>> {
        Ok(Box::new(Tcp(self.0.try_clone()?)))
    }
    fn describe(&self) -> String {
        self.0
            .peer_addr()
            .map(|a| format!("tcp:{a}"))
            .unwrap_or_else(|_| "tcp".into())
    }
}

struct Serial {
    port: Box<dyn serialport::SerialPort>,
    name: String,
}

impl Transport for Serial {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.port.write_all(data)?;
        self.port.flush()
    }
    fn read_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.port
            .set_timeout(timeout.max(Duration::from_millis(1)))
            .map_err(io::Error::other)?;
        match self.port.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if timed_out(&e) => Ok(0),
            Err(e) => Err(e),
        }
    }
    fn try_clone(&self) -> io::Result<Box<dyn Transport>> {
        let port = self.port.try_clone().map_err(io::Error::other)?;
        Ok(Box::new(Serial {
            port,
            name: self.name.clone(),
        }))
    }
    fn describe(&self) -> String {
        format!("serial:{}", self.name)
    }
}

/// Serial ports present on this machine.
pub fn serial_ports() -> Vec<serde_json::Value> {
    serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let kind = match p.port_type {
                serialport::SerialPortType::UsbPort(u) => format!(
                    "usb {:04x}:{:04x} {} {}",
                    u.vid,
                    u.pid,
                    u.manufacturer.unwrap_or_default(),
                    u.product.unwrap_or_default()
                ),
                serialport::SerialPortType::PciPort => "pci".into(),
                serialport::SerialPortType::BluetoothPort => "bluetooth".into(),
                serialport::SerialPortType::Unknown => "unknown".into(),
            };
            serde_json::json!({ "path": p.port_name, "type": kind.trim() })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoints() {
        assert_eq!(
            Endpoint::parse("localhost:1234").unwrap(),
            Endpoint::Tcp {
                host: "localhost".into(),
                port: 1234
            }
        );
        assert_eq!(
            Endpoint::parse(":3333").unwrap(),
            Endpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 3333
            }
        );
        assert_eq!(
            Endpoint::parse("/dev/ttyUSB0@9600").unwrap(),
            Endpoint::Serial {
                path: "/dev/ttyUSB0".into(),
                baud: 9600
            }
        );
        assert_eq!(
            Endpoint::parse("COM3").unwrap(),
            Endpoint::Serial {
                path: "COM3".into(),
                baud: 115_200
            }
        );
        assert_eq!(
            Endpoint::parse("serial:/dev/ttyACM0").unwrap(),
            Endpoint::Serial {
                path: "/dev/ttyACM0".into(),
                baud: 115_200
            }
        );
    }
}
