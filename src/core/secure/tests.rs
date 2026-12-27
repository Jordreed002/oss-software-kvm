use super::super::proto::Message;
use super::*;
use std::net::{Ipv4Addr, TcpListener};
use std::thread;

const WAIT: Duration = Duration::from_secs(2);

/// Use ephemeral loopback ports and in-memory credentials only. Bound setup
/// here; pair() installs read and write timeouts on both connected sockets.
fn loopback(
    a: Option<&Secret>,
    b: Option<&Secret>,
) -> (io::Result<Handshake>, io::Result<Handshake>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = TcpStream::connect_timeout(&listener.local_addr().unwrap(), WAIT).unwrap();
    let deadline = Instant::now() + WAIT;
    let server = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("loopback accept failed: {e}"),
        }
    };
    server.set_nonblocking(false).unwrap();
    drop(listener);
    thread::scope(|scope| {
        let remote = scope.spawn(move || pair(server, true, b));
        (pair(client, false, a), remote.join().unwrap())
    })
}

fn exchange(a: &mut Handshake, b: &mut Handshake) {
    let outgoing = Message::Move { dx: -23, dy: 57 };
    let reply = Message::Stop { id: 27 };
    a.writer.send(&outgoing.encode()).unwrap();
    b.writer.send(&reply.encode()).unwrap();
    assert_eq!(
        Message::decode(&b.reader.recv().unwrap()).unwrap(),
        outgoing
    );
    assert_eq!(Message::decode(&a.reader.recv().unwrap()).unwrap(), reply);
}

#[test]
fn matching_codes_and_mutual_approval_then_remembered_reconnect() {
    let (a, b) = loopback(None, None);
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    assert!(a.sas.is_some_and(|code| code < 1_000_000));
    assert_eq!(a.sas, b.sas);
    a.writer.send_approval().unwrap();
    b.writer.send_approval().unwrap();
    let deadline = Instant::now() + WAIT;
    a.reader.recv_approval(deadline).unwrap();
    b.reader.recv_approval(deadline).unwrap();
    exchange(&mut a, &mut b);

    let saved_a = a.remember.take().unwrap();
    let saved_b = b.remember.take().unwrap();
    drop((a, b));
    let (a, b) = loopback(Some(&saved_a), Some(&saved_b));
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    assert!(a.sas.is_none() && b.sas.is_none());
    assert!(a.remember.is_none() && b.remember.is_none());
    exchange(&mut a, &mut b);
}

#[test]
fn different_or_missing_remembered_peer_ends_both_handshakes() {
    let a = Secret([1; SECRET_LEN]);
    let b = Secret([2; SECRET_LEN]);
    for (left, right) in [(Some(&a), Some(&b)), (Some(&a), None), (None, Some(&b))] {
        let (client, server) = loopback(left, right);
        for result in [client, server] {
            assert_eq!(
                result.err().expect("unexpected pairing").kind(),
                io::ErrorKind::NotConnected
            );
        }
    }
}
