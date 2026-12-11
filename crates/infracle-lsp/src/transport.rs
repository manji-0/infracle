//! The standard input and output as a [`Connection`], as `Connection::stdio` of `lsp-server`,
//! except that one message whose body does not parse is skipped, with a line on the standard
//! error, instead of ending the server (audit X3). A broken frame (a header without
//! `Content-Length`, or one that does not parse) still ends it: past it nothing says where the
//! next message starts.

use crossbeam_channel::bounded;
use lsp_server::{Connection, Message};
use std::io::{self, BufRead, Read};
use std::thread::{self, JoinHandle};

pub struct IoThreads {
    reader: JoinHandle<io::Result<()>>,
    writer: JoinHandle<io::Result<()>>,
}

impl IoThreads {
    pub fn join(self) -> io::Result<()> {
        let read = self
            .reader
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("reader panicked")));
        let wrote = self
            .writer
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("writer panicked")));
        read.and(wrote)
    }
}

pub fn stdio() -> (Connection, IoThreads) {
    let (writer_sender, writer_receiver) = bounded::<Message>(0);
    let writer = thread::spawn(move || {
        let stdout = io::stdout();
        let mut stdout = stdout.lock();
        writer_receiver
            .into_iter()
            .try_for_each(|m| m.write(&mut stdout))
    });
    let (reader_sender, reader_receiver) = bounded::<Message>(0);
    let reader = thread::spawn(move || {
        let stdin = io::stdin();
        let mut stdin = stdin.lock();
        while let Some(body) = frame(&mut stdin)? {
            let message = match parse(body) {
                Ok(m) => m,
                Err(why) => {
                    eprintln!("infracle lsp: skipped a message: {why}");
                    continue;
                }
            };
            let exit = matches!(&message, Message::Notification(n) if n.method == "exit");
            if reader_sender.send(message).is_err() || exit {
                break;
            }
        }
        Ok(())
    });
    let connection = Connection {
        sender: writer_sender,
        receiver: reader_receiver,
    };
    (connection, IoThreads { reader, writer })
}

/// The body of the next message, `None` at the end of the input.
pub fn frame(input: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let broken = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
    let mut size = None;
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let Some(header) = line.strip_suffix("\r\n") else {
            return Err(broken(format!("malformed header: {line:?}")));
        };
        if header.is_empty() {
            break;
        }
        let (name, value) = header
            .split_once(": ")
            .ok_or_else(|| broken(format!("malformed header: {header:?}")))?;
        if name.eq_ignore_ascii_case("Content-Length") {
            size = Some(value.parse::<usize>().map_err(|e| broken(e.to_string()))?);
        }
    }
    let size = size.ok_or_else(|| broken("no Content-Length".into()))?;
    let mut body = Vec::new();
    input.take(size as u64).read_to_end(&mut body)?;
    if body.len() < size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(body))
}

/// A message from its body, or why it is none. A message is a JSON object: serde would also
/// read an array as the fields of one in order, and `["exit"]` as the exit notification.
pub fn parse(body: Vec<u8>) -> Result<Message, String> {
    let text = String::from_utf8(body).map_err(|e| e.to_string())?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if !value.is_object() {
        return Err("a message is a JSON object".into());
    }
    serde_json::from_value(value).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_body_that_does_not_parse_is_skipped_and_the_next_one_read() {
        let mut input = Vec::new();
        input.extend(framed(b"{\"jsonrpc\": \"2.0\", \"id\": 1, \"method\""));
        input.extend(framed(b"Content-Length: 3"));
        input.extend(framed(b"[1, 2]"));
        input.extend(framed(b"[\"exit\"]"));
        input.extend(framed(&[0xff, 0xfe]));
        input.extend(framed(b"{\"jsonrpc\": \"2.0\", \"method\": \"exit\"}"));
        let mut input = io::Cursor::new(input);
        let mut parsed = Vec::new();
        while let Some(body) = frame(&mut input).unwrap() {
            parsed.push(parse(body).is_ok());
        }
        assert_eq!(parsed, [false, false, false, false, false, true]);
    }

    #[test]
    fn a_frame_without_a_length_is_an_error() {
        let mut input = io::Cursor::new(b"Content-Type: x\r\n\r\n{}".to_vec());
        assert!(frame(&mut input).is_err());
    }
}
