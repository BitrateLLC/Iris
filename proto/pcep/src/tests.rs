use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use iris_core::{Constraints, PathQuestion, TeEnd, TeLink, TeNetwork};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::lsp::Abilities;
use crate::packet::{
    ERROR, INCLUDE, Kind, LOAD_BALANCING, METRIC, Message, NO_PATH, Object, Open, TOGETHER,
    write_route,
};
use crate::request::{answers, ask, serve};
use crate::session::{self, Event, Parameters};

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// 1 - 2 - 4 costs 2, and 1 - 3 - 4 costs 4. Router 1 has the address 10.0.12.1 towards 2.
pub fn network() -> Vec<Arc<TeNetwork>> {
    let id = |n: u8| [9, 9, 9, n].into();
    let links = [(1, 2, 1), (2, 4, 1), (1, 3, 2), (3, 4, 2)];
    let links = links.into_iter().flat_map(|(a, b, metric)| {
        [(a, b), (b, a)].map(|(from, to)| {
            let address = |end| Some(ip(&format!("10.0.{a}{b}.{end}")));
            TeLink {
                from: id(from),
                to: TeEnd::Router(id(to)),
                local: address(from),
                remote: address(to),
                metric,
                free: [100.0; 8],
                groups: [u16::from(b)].into(),
            }
        })
    });
    vec![Arc::new(TeNetwork {
        // This is a server somewhere else.
        own: Some(id(9)),
        routers: (1..=4).map(|n| (id(n), IpAddr::from(id(n)))).collect(),
        links: links.collect(),
        segments: Default::default(),
    })]
}

fn question(to: &str) -> PathQuestion {
    PathQuestion {
        from: ip("9.9.9.1"),
        to: ip(to),
        wanted: Constraints::default(),
        hold: 7,
        existing: None,
    }
}

/// Sends a message as it would arrive.
fn send(message: &Message) -> Vec<Message> {
    let read = |message: &Message| {
        let bytes = message.write();
        let len = Message::length(*bytes.first_chunk().unwrap()).unwrap();
        assert_eq!(len + 4, bytes.len());
        Message::read(bytes[1], &bytes[4..]).unwrap()
    };
    serve(&network(), &read(message), None)
        .iter()
        .map(read)
        .collect()
}

fn paths(message: &Message) -> Vec<(u32, Result<Vec<String>, String>)> {
    let all = send(message);
    let answers = all.iter().flat_map(answers);
    answers
        .map(|(number, answer)| {
            let path = answer.map(|path| path.iter().map(|s| s.address.to_string()).collect());
            (number, path)
        })
        .collect()
}

fn way(hops: [&str; 2]) -> Result<Vec<String>, String> {
    Ok(hops.map(Into::into).into())
}

const OVER_2: [&str; 2] = ["10.0.12.2", "10.0.24.4"];
const OVER_3: [&str; 2] = ["10.0.13.3", "10.0.34.4"];

#[test]
fn rfc5440_paths_for_clients() {
    let mut q = question("9.9.9.4");
    let path = |q: &PathQuestion| paths(&ask(7, q).unwrap()).remove(0);
    assert_eq!(path(&q), (7, way(OVER_2)));
    q.wanted.exclude = [2].into();
    assert_eq!(path(&q), (7, way(OVER_3)));
    q.wanted.bandwidth = 101.0;
    assert!(path(&q).1.unwrap_err().contains("no path that fits"));
    // What the old one has can be used again.
    q.existing = Some((OVER_3.map(ip).into(), 50.0));
    assert_eq!(path(&q), (7, way(OVER_3)));
    let error = path(&question("9.9.9.7")).1.unwrap_err();
    assert!(error.contains("does not know the destination"), "{error}");

    let q = question("9.9.9.4");
    let with = |more: Object| {
        let mut message = ask(7, &q).unwrap();
        message.objects.push(more);
        message
    };
    let via = |address: &str| {
        let step = iris_core::PathStep {
            address: ip(address),
            loose: false,
        };
        Object::new(INCLUDE, write_route(&[step]))
    };
    assert_eq!(paths(&with(via("9.9.9.3"))), [(7, way(OVER_3))]);
    // At most three, and the client wants to know what it is.
    let bound = [&[0, 0, 3, 2][..], &3_f32.to_be_bytes()].concat();
    let answer = &send(&with(Object::new(METRIC, bound.clone())))[0];
    assert_eq!(answer.find(METRIC).unwrap().number(4), Some(2.0));
    let mut both = with(via("9.9.9.3"));
    both.objects.push(Object::new(METRIC, bound));
    assert!(send(&both)[0].find(NO_PATH).is_some());

    let code = |message: &Message| {
        let error = &send(message)[0];
        assert_eq!(error.kind, Ok(Kind::Error));
        let object = error.find(ERROR).unwrap();
        (object.body[2], object.body[3])
    };
    assert_eq!(code(&with(Object::new((99, 1), [0; 4]))), (3, 1));
    assert_eq!(code(&with(Object::new(LOAD_BALANCING, [0; 8]))), (4, 1));
    let mut optional = Object::new((99, 1), [0; 4]);
    optional.must = false;
    let answer = &send(&with(optional))[0];
    assert!(answer.find((99, 1)).unwrap().ignored);
    let mut message = ask(7, &q).unwrap();
    message.objects.remove(1);
    assert_eq!(code(&message), (6, 3));
    message.objects.remove(0);
    assert_eq!(code(&message), (6, 1));
    let old = PathQuestion {
        existing: Some((Vec::new(), 1.0)),
        ..q.clone()
    };
    let mut message = ask(7, &old).unwrap();
    message.objects.retain(|object| object.class != (8, 1));
    assert_eq!(code(&message), (6, 2));
}

#[test]
fn rfc5440_paths_that_share_nothing() {
    let q = question("9.9.9.4");
    let two = |flags: u8, numbers: [u32; 2]| {
        let mut body = vec![0, 0, 0, flags];
        body.extend(numbers.iter().flat_map(|n| n.to_be_bytes()));
        let mut objects = vec![Object::new(TOGETHER, body)];
        for number in [1, 2] {
            objects.extend(ask(number, &q).unwrap().objects);
        }
        Message::new(Kind::Request, objects)
    };
    assert_eq!(paths(&two(0, [1, 2])), [(1, way(OVER_2)), (2, way(OVER_2))]);
    for flags in [1, 2, 3] {
        let expected = [(1, way(OVER_2)), (2, way(OVER_3))];
        assert_eq!(paths(&two(flags, [1, 2])), expected);
    }
    // One of them is not there.
    let all = send(&two(1, [1, 5]));
    assert_eq!(all[0].find(ERROR).unwrap().body[2], 7);
    assert_eq!(answers(&all[1]), answers(&send(&ask(2, &q).unwrap())[0]));
}

type End = (mpsc::Sender<Message>, mpsc::Receiver<session::Report>);

fn start(stream: tokio::io::DuplexStream, keepalive: u8, dead: u8) -> End {
    let (outgoing, messages) = mpsc::channel(8);
    let (reports, events) = mpsc::channel(8);
    let open = Open {
        keepalive,
        dead,
        number: 1,
        abilities: Abilities::own(true),
    };
    let parameters = Parameters {
        peer: ip("9.9.9.9"),
        id: 1,
        open,
    };
    tokio::spawn(session::run(stream, parameters, messages, reports));
    (outgoing, events)
}

async fn next(end: &mut End) -> Event {
    let event = timeout(Duration::from_secs(600), end.1.recv()).await;
    event.unwrap().unwrap().2
}

#[tokio::test(start_paused = true)]
async fn rfc5440_sessions() {
    let (a, b) = tokio::io::duplex(4096);
    let (mut a, mut b) = (start(a, 1, 4), start(b, 30, 120));
    assert!(matches!(next(&mut a).await, Event::Up(_)));
    assert!(matches!(next(&mut b).await, Event::Up(_)));
    // Keepalives keep it up.
    tokio::time::sleep(Duration::from_secs(500)).await;
    let message = ask(3, &question("9.9.9.4")).unwrap();
    a.0.send(message.clone()).await.unwrap();
    assert!(matches!(next(&mut b).await, Event::Message(m) if m == message));
    // Something unknown gets an error.
    let unknown = Message {
        kind: Err(99),
        objects: Vec::new(),
    };
    b.0.send(unknown).await.unwrap();
    assert!(matches!(next(&mut b).await, Event::Message(m) if m.kind == Ok(Kind::Error)));
    a.0.send(session::cease()).await.unwrap();
    let Event::Down(reason) = next(&mut b).await else {
        panic!("still up");
    };
    assert_eq!(reason, "closed by the neighbor");

    // Nobody on the other side, or somebody who stops talking
    let (a, _silent) = tokio::io::duplex(4096);
    let Event::Down(reason) = next(&mut start(a, 1, 4)).await else {
        panic!("not down");
    };
    assert_eq!(reason, "no Open message");
    let (a, mut other) = tokio::io::duplex(4096);
    let mut a = start(a, 1, 4);
    let open = Open {
        keepalive: 2,
        dead: 8,
        number: 0,
        abilities: Abilities::default(),
    };
    for message in [
        Message::new(Kind::Open, vec![open.object()]),
        Message::new(Kind::Keepalive, vec![]),
    ] {
        tokio::io::AsyncWriteExt::write_all(&mut other, &message.write())
            .await
            .unwrap();
    }
    assert!(matches!(next(&mut a).await, Event::Up(_)));
    let Event::Down(reason) = next(&mut a).await else {
        panic!("still up");
    };
    assert_eq!(reason, "nothing heard for too long");
}

#[test]
fn garbage_is_no_message() {
    let bytes = ask(1, &question("9.9.9.4")).unwrap().write();
    for len in 4..bytes.len() {
        if let Some(message) = Message::read(3, &bytes[4..len]) {
            serve(&network(), &message, None);
        }
    }
    for at in 4..bytes.len() {
        for value in [0, 1, 0x7f, 0xff] {
            let mut bytes = bytes.clone();
            bytes[at] = value;
            if let Some(message) = Message::read(3, &bytes[4..]) {
                serve(&network(), &message, None);
                answers(&message);
            }
        }
    }
}
