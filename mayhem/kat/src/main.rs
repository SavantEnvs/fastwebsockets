// KAT (known-answer-test) probe for the fastwebsockets Mayhem integration.
//
// Feeds FIXED, byte-exact RFC 6455 frames through the real fastwebsockets frame
// parser (`WebSocket::after_handshake` + `read_frame`) and the public `unmask`
// helper, then prints the decoded values. mayhem/test.sh asserts every line
// exactly — that is the behavioral oracle (SPEC §6.3). No file I/O, no network.
//
// Expected stdout (asserted verbatim by mayhem/test.sh):
//   Hello              <- unmask() of the RFC 6455 §5.7 masked "Hello" payload
//   Text               <- opcode of the parsed masked text frame
//   fin=true len=5     <- FIN flag + payload length of that frame
//   Hello              <- its unmasked payload
//   Binary 300 51300   <- opcode, len, byte-sum of a masked 16-bit-extended-length frame

use std::pin::Pin;
use std::task::{Context, Poll};

use fastwebsockets::{OpCode, Role, WebSocket};

/// A fixed in-memory byte stream: serves the canned bytes, then signals EOF
/// (Poll::Ready with an empty buffer), so a truncated frame errors out instead
/// of hanging. Writes (auto close/pong replies) are swallowed.
struct FixedStream {
  data: Vec<u8>,
}

impl tokio::io::AsyncRead for FixedStream {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    let this = self.get_mut();
    let len = std::cmp::min(buf.remaining(), this.data.len());
    let chunk: Vec<u8> = this.data.drain(..len).collect();
    buf.put_slice(&chunk);
    // len == 0 => EOF (read_buf sees 0 new bytes)
    Poll::Ready(Ok(()))
  }
}

impl tokio::io::AsyncWrite for FixedStream {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    Poll::Ready(Ok(buf.len()))
  }
  fn poll_flush(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }
  fn poll_shutdown(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

fn parse_one(bytes: Vec<u8>) -> fastwebsockets::Frame<'static> {
  let stream = FixedStream { data: bytes };
  let mut ws = WebSocket::after_handshake(stream, Role::Server);
  ws.set_writev(false);
  ws.set_auto_close(true);
  ws.set_auto_pong(true);
  futures::executor::block_on(ws.read_frame()).expect("read_frame failed")
}

fn main() {
  // 1. The RFC 6455 §5.7 example: payload "Hello" masked with key 37 fa 21 3d.
  let mut masked = vec![0x7f, 0x9f, 0x4d, 0x51, 0x58];
  fastwebsockets::unmask(&mut masked, [0x37, 0xfa, 0x21, 0x3d]);
  println!("{}", String::from_utf8_lossy(&masked));

  // 2. The full single masked text frame from the same RFC example.
  let frame = parse_one(vec![
    0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
  ]);
  println!("{:?}", frame.opcode);
  println!("fin={} len={}", frame.fin, frame.payload.len());
  println!("{}", String::from_utf8_lossy(&frame.payload));

  // 3. A masked binary frame with a 16-bit extended length (126 marker, len 300).
  let key = [0x11u8, 0x22, 0x33, 0x44];
  let mut bytes = vec![0x82, 0xFE, 0x01, 0x2C, key[0], key[1], key[2], key[3]];
  for i in 0..300usize {
    bytes.push(0xABu8 ^ key[i % 4]);
  }
  let frame = parse_one(bytes);
  let sum: u64 = frame.payload.iter().map(|b| *b as u64).sum();
  println!("{:?} {} {}", frame.opcode, frame.payload.len(), sum);

  // Sanity: keep OpCode in scope so an API change here fails the build loudly.
  assert_eq!(OpCode::Binary as u8, 0x2);
}
