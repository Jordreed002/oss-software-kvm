use super::*;
use keymap::scan::LEFT_CTRL;

const LOCK_OPT_IN: u32 = FEATURE_PREFERENCES | FEATURE_LOCK | FEATURE_LOCK_ENABLED;
const CENTER: (i32, i32) = (500, 500);

#[test]
fn updater_needs_a_fresh_ui_reply_and_a_working_local_input_backend_but_no_peer() {
    let (mut e, fake) = engine(CENTER);
    assert!(e.session.is_none());
    assert!(e.updater(Request::Check));
    let first = e.snapshot.health_check;
    assert!(!e.confirm_health(first.wrapping_sub(1)));
    fake.lock().unwrap().input_stalled = true;
    assert!(!e.confirm_health(first));
    fake.lock().unwrap().input_stalled = false;
    assert!(!e.confirm_health(first));
    e.snapshot.save_failed = true;
    assert!(e.updater(Request::Check));
    assert!(!e.confirm_health(e.snapshot.health_check));
    e.snapshot.save_failed = false;
    e.local.displays.clear();
    assert!(e.updater(Request::Check));
    assert!(!e.confirm_health(e.snapshot.health_check));
    e.local.displays.push(screen());
    assert!(e.updater(Request::Check));
    assert!(e.confirm_health(e.snapshot.health_check));
}

#[test]
fn legacy_capabilities_do_not_enable_unrestricted_sharing() {
    let (mut e, _, _out) = paired();
    e.settings.lock_together = true;
    e.command(Command::SetClipboard(ClipboardMode::Text));
    assert_eq!(e.features() & 3, 0);
    deliver(&mut e, Message::Features(3));
    assert_eq!(e.snapshot.sharing, ClipboardMode::Off);
    assert!(!e.snapshot.peer_lock_enabled);
    deliver(
        &mut e,
        Message::Features(FEATURE_CLIPBOARD | FEATURE_PREFERENCES | FEATURE_IMAGES),
    );
    assert_eq!(e.snapshot.sharing, ClipboardMode::Text);
}

#[test]
fn stale_lock_consent_is_never_inherited_by_a_new_pair() {
    let (mut e, _, _out) = paired();
    e.settings.lock_together = true;
    e.snapshot.lock_together = true;
    e.settings.clipboard = ClipboardMode::TextAndImages;
    e.pairing_clipboard = ClipboardMode::Text;
    e.approved = true;
    e.network(NetEvent::Connected).unwrap();
    assert!(!e.settings.lock_together && !e.snapshot.lock_together);
    assert_eq!(e.features() & FEATURE_LOCK_ENABLED, 0);
    assert_eq!(e.settings.clipboard, ClipboardMode::Text);
    assert!(e.network(NetEvent::TrustMissing).is_err());
    assert!(!e.snapshot.remembered);
    assert_eq!(e.settings.clipboard, ClipboardMode::Off);
    assert!(e.settings.link.is_none());
}

#[test]
fn an_unknown_lock_reading_preserves_a_locked_screen_and_declines_requests() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = true;
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    e.screen_locked = true;
    fake.lock().unwrap().locked = None;
    deliver(&mut e, Message::Lock);
    assert!(e.screen_locked && !e.snapshot.lock_supported);
    assert_eq!(fake.lock().unwrap().locks, 0);
    assert_eq!(out.try_recv().unwrap(), Message::LockFailed);
    assert_eq!(e.features() & FEATURE_LOCK, 0);
}

#[test]
fn peer_build_and_latency_are_bounded_and_cleared_on_disconnect() {
    let (mut e, _, _out) = paired();
    for v in [
        "not-a-version",
        "1.2",
        "192.168.0.1",
        "0.1.2+private",
        "0.1.65536",
    ] {
        deliver(&mut e, Message::Version(v.into()));
        assert!(e.snapshot.peer_version.is_none());
    }
    deliver(&mut e, Message::Version("0.4.0".into()));
    assert_eq!(e.snapshot.peer_version.as_deref(), Some("0.4.0"));
    let at = Instant::now();
    e.pending_probe = Some((17, at));
    deliver(&mut e, Message::Echo(18));
    assert!(e.snapshot.latency.is_none());
    let elapsed = Duration::from_millis(5);
    e.incoming(at + elapsed, Message::Echo(17), None).unwrap();
    assert_eq!(e.snapshot.latency, Some(elapsed));
    e.command(Command::Disconnect);
    assert!(e.snapshot.peer_version.is_none() && e.snapshot.latency.is_none());
}

#[test]
fn disconnect_save_failure_is_visible_retried_and_survives_restart() {
    let (mut e, _, _out) = paired();
    let dir = std::env::temp_dir().join(format!("switchboard-retry-{}", rand::random::<u64>()));
    let load = || Settings::load_from(Some(dir.clone()), true);
    e.settings = load();
    e.settings.link = Some(Link {
        listening: false,
        ip: Ipv4Addr::new(192, 168, 0, 11),
    });
    e.settings.clipboard = ClipboardMode::TextAndImages;
    e.save();
    let machine = e.settings.machine;
    assert!(load().link.is_some());
    // Place a file where the settings directory belongs. Works without chmod,
    // administrator rights or tampering with the user's actual configuration.
    let moved = dir.with_extension("saved");
    std::fs::rename(&dir, &moved).unwrap();
    std::fs::write(&dir, []).unwrap();
    e.command(Command::SetClipboard(ClipboardMode::Off));
    e.command(Command::Disconnect);
    assert!(e.unsaved && e.snapshot.save_failed);
    assert!(e.retry_at.is_none() && e.settings.link.is_none());
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(moved, &dir).unwrap();
    e.next_save = Instant::now();
    e.tick().unwrap();
    assert!(!e.unsaved && !e.snapshot.save_failed);
    let restarted = load();
    assert_eq!(restarted.machine, machine);
    assert!(restarted.link.is_none());
    assert_eq!(restarted.clipboard, ClipboardMode::Off);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_listener_with_legacy_settings_learns_the_adapter_without_changing_ip() {
    let (mut e, _, _out) = paired();
    let ip = Ipv4Addr::new(192, 168, 0, 11);
    let dir = std::env::temp_dir().join(format!("switchboard-adapter-{}", rand::random::<u64>()));
    e.settings = Settings::load_from(Some(dir.clone()), true);
    e.settings.link = Some(Link {
        listening: true,
        ip,
    });
    e.settings.local_address = ip.to_string();
    e.link = e.settings.link;
    e.snapshot.addresses = vec![Address::fixture("Wi-Fi", ip)];
    e.network(NetEvent::Connected).unwrap();
    let saved = Settings::load_from(Some(dir.clone()), true);
    assert_eq!(saved.adapter, "Wi-Fi");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn authentication_is_required_before_a_new_address_is_remembered() {
    let (mut e, _, _out) = paired();
    let old = Link {
        listening: false,
        ip: Ipv4Addr::new(192, 168, 0, 11),
    };
    let moved = Link {
        ip: Ipv4Addr::new(192, 168, 0, 15),
        ..old
    };
    e.settings.link = Some(old);
    e.link = Some(moved);
    e.snapshot.remembered = true;
    e.session.as_mut().unwrap().paired = false;
    assert_eq!(e.network(NetEvent::Confirm(123456)), Err(DIFFERENT));
    assert_eq!(e.settings.link, Some(old));
    e.network(NetEvent::Connected).unwrap();
    assert_eq!(e.settings.link, Some(moved));
    assert_eq!(e.settings.peer_address, moved.ip.to_string());
    e.command(Command::Disconnect);
    e.networks_changed(Vec::new(), true);
    assert!(e.retry_at.is_none());
}

#[test]
fn undo_and_reset_keep_versions_newer_than_edits_from_either_computer() {
    let (mut e, _, _out) = paired();
    let mut peer = e.local.clone();
    peer.id = e.local.id.wrapping_add(2);
    let initial = arrangement::initial_doc(&e.local, &peer, e.local.id);
    let mut placement = *initial.placement(peer.id).unwrap();
    e.peer = Some(peer);
    e.doc = Some(initial.clone());
    for _ in 0..2 {
        placement.scale *= 1.1;
        e.place_peer(placement);
    }
    let edited = e.doc.clone().unwrap();
    assert_ne!(edited.placements, initial.placements);
    e.command(Command::UndoLayout);
    let undone = e.doc.clone().unwrap();
    assert!(undone.newer_than(&edited));
    assert_eq!(undone.placements, initial.placements);
    assert!(e.undo.is_none());
    e.place_peer(placement);
    e.command(Command::ResetLayout);
    let reset = e.doc.clone().unwrap();
    assert!(reset.newer_than(&undone));
    assert_eq!(reset.placements, initial.placements);
    let mut remote = edited;
    remote.version = reset.version + 1;
    deliver(&mut e, Message::Layout(remote));
    assert!(e.undo.is_none());
}

fn paired() -> (Engine, Arc<Mutex<Fake>>, Receiver<Message>) {
    let (mut e, fake) = engine(CENTER);
    let (session, out) = Session::test_pair();
    e.session = Some(session);
    e.settings.inputs = Inputs::Both;
    (e, fake, out)
}

fn deliver(e: &mut Engine, message: Message) {
    e.incoming(Instant::now(), message, None).unwrap();
}

fn enter(id: u32) -> Message {
    Message::Enter {
        id,
        inputs: Inputs::Both,
        at: None,
    }
}

/// Exercise both engines together through the wire codec and outbound queues.
/// The platform, paired transport and displays stay entirely in memory.
#[test]
fn two_engines_agree_on_layout_and_release_control_in_both_directions() {
    let (mut left, left_os, from_left) = paired();
    let (mut right, right_os, from_right) = paired();
    for (engine, id) in [(&mut left, 1), (&mut right, 3)] {
        engine.local.id = id;
        engine.local.name = format!("Screen {id}");
        engine.network(NetEvent::Connected).unwrap();
    }
    let exchange = |left: &mut Engine, right: &mut Engine| {
        for _ in 0..20 {
            let mut moved = false;
            for (target, source) in [(&mut *right, &from_left), (&mut *left, &from_right)] {
                for frame in source.try_iter() {
                    let message = Message::decode(&frame.encode()).unwrap();
                    target
                        .network(NetEvent::Message(Instant::now(), message))
                        .unwrap();
                    moved = true;
                }
            }
            if !moved {
                left.publish();
                right.publish();
                return;
            }
        }
        panic!("the two peers did not settle");
    };
    exchange(&mut left, &mut right);
    assert_eq!(left.doc, right.doc);
    for engine in [&left, &right] {
        assert_eq!(engine.snapshot.phase, Phase::Ready);
        assert_eq!(
            engine.snapshot.peer_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert!(!engine.seams.is_empty());
        assert_eq!(engine.snapshot.sharing, ClipboardMode::Off);
    }

    left.command(Command::Toggle);
    left.captured(Captured::Key {
        scan: LEFT_CTRL,
        down: true,
    });
    left.captured(Captured::Button {
        button: 0,
        down: true,
    });
    exchange(&mut left, &mut right);
    assert_eq!(left.snapshot.phase, Phase::Sending(Inputs::Both));
    assert_eq!(right.snapshot.phase, Phase::Receiving(Inputs::Both));
    assert_eq!(right_os.lock().unwrap().buttons, [(0, true)]);
    assert_eq!(right_os.lock().unwrap().keys, [(LEFT_CTRL, true)]);
    // The receiver can explicitly hand back even when a button is held.
    right.command(Command::Toggle);
    exchange(&mut left, &mut right);
    assert_eq!(left.snapshot.phase, Phase::Ready);
    assert_eq!(right.snapshot.phase, Phase::Ready);
    assert!(right_os.lock().unwrap().releases > 0);

    right.command(Command::SetInputs(Inputs::Keyboard));
    right.captured(Captured::Hotkey);
    right.captured(Captured::Button {
        button: 0,
        down: true,
    });
    right.captured(Captured::Key {
        scan: 0x1e,
        down: true,
    });
    exchange(&mut left, &mut right);
    assert_eq!(left.snapshot.phase, Phase::Receiving(Inputs::Keyboard));
    assert!(left_os.lock().unwrap().buttons.is_empty());
    right.captured(Captured::Escape);
    exchange(&mut left, &mut right);
    assert_eq!(left.snapshot.phase, Phase::Ready);
    assert_eq!(right.snapshot.phase, Phase::Ready);
    assert_eq!(left_os.lock().unwrap().keys, [(0x1e, true), (0x1e, false)]);
}

#[test]
fn connection_loss_releases_an_injected_drag_and_modifier_and_ignores_late_events() {
    let (mut e, fake, _out) = paired();
    deliver(&mut e, enter(42));
    deliver(
        &mut e,
        Message::Key {
            scan: LEFT_CTRL,
            down: true,
        },
    );
    let press = Message::Button {
        button: 0,
        down: true,
    };
    deliver(&mut e, press.clone());
    deliver(&mut e, press.clone());
    assert!(matches!(&e.handoff, Handoff::Receiving(h) if h.held == 1));

    let generation = e.generation;
    let (_tx, rx) = mpsc::channel();
    let lost = || {
        Msg::Net(
            generation,
            NetEvent::Failed(io::ErrorKind::ConnectionReset.into()),
        )
    };
    assert!(e.handle(lost(), &rx));
    assert!(!e.paired());
    assert!(matches!(e.handoff, Handoff::None));
    assert_ne!(generation, e.generation);
    assert_eq!(fake.lock().unwrap().releases, 1);

    // Reuse the same handoff id so the session generation is the only guard.
    let (session, _out) = Session::test_pair();
    e.session = Some(session);
    deliver(&mut e, enter(42));
    for message in [
        press,
        Message::Key {
            scan: LEFT_CTRL,
            down: false,
        },
        Message::Move { dx: 80, dy: 0 },
        Message::Stop { id: 42 },
    ] {
        let event = NetEvent::Message(Instant::now(), message);
        assert!(e.handle(Msg::Net(generation, event), &rx));
    }
    assert!(e.handle(lost(), &rx));
    assert!(e.paired());
    assert!(matches!(&e.handoff, Handoff::Receiving(h) if h.held == 0 && h.at == CENTER));
    let fake = fake.lock().unwrap();
    assert_eq!(fake.buttons, [(0, true)]);
    assert_eq!(fake.keys, [(LEFT_CTRL, true)]);
    assert_eq!(fake.releases, 1);
}

#[test]
fn capture_loss_releases_ordinary_keys_then_modifiers_before_stop() {
    let (mut e, _, out) = paired();
    e.next_id = 7;
    e.toggle();
    assert_eq!(out.try_recv().unwrap(), enter(8));
    for scan in [LEFT_CTRL, 0x1e] {
        e.captured(Captured::Key { scan, down: true });
        assert_eq!(out.try_recv().unwrap(), Message::Key { scan, down: true });
    }
    e.captured(Captured::Lost);
    assert!(matches!(e.handoff, Handoff::None));
    assert_eq!(
        out.try_iter().collect::<Vec<_>>(),
        [
            Message::Key {
                scan: 0x1e,
                down: false
            },
            Message::Key {
                scan: LEFT_CTRL,
                down: false
            },
            Message::Stop { id: 8 },
        ]
    );
}

#[test]
fn simultaneous_crossings_wait_for_the_matching_stop_on_each_side() {
    let (mut a, _, from_a) = paired();
    let (mut b, _, from_b) = paired();
    a.next_id = 10;
    b.next_id = 20;
    a.toggle();
    b.toggle();
    deliver(&mut a, from_b.try_recv().unwrap());
    deliver(&mut b, from_a.try_recv().unwrap());
    for e in [&mut a, &mut b] {
        assert!(matches!(e.handoff, Handoff::None));
        assert!(e.collision.is_some());
        deliver(e, Message::Stop { id: 99 });
        assert!(e.collision.is_some());
        assert!(!e.polling_edges());
        e.toggle();
        assert!(matches!(e.handoff, Handoff::None));
    }
    deliver(&mut a, from_b.try_recv().unwrap());
    deliver(&mut b, from_a.try_recv().unwrap());
    assert!(a.collision.is_none() && b.collision.is_none());
    assert!(a.polling_edges() && b.polling_edges());
    a.toggle();
    deliver(&mut b, from_a.try_recv().unwrap());
    assert!(matches!(b.handoff, Handoff::Receiving(_)));
}

#[test]
fn only_the_first_lock_after_a_peer_request_is_an_echo() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = true;
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    deliver(&mut e, Message::Lock);
    e.poll_lock().unwrap();
    assert!(e.locked_by_peer.is_none());
    assert!(e.screen_locked);
    assert!(!out.try_iter().any(|m| m == Message::Lock));

    fake.lock().unwrap().locked = Some(false);
    e.poll_lock().unwrap();
    fake.lock().unwrap().locked = Some(true);
    e.poll_lock().unwrap();
    e.poll_lock().unwrap();
    assert_eq!(out.try_iter().filter(|m| *m == Message::Lock).count(), 1);
    assert_eq!(fake.lock().unwrap().locks, 1);
}

#[test]
fn failed_stop_does_not_skip_a_requested_local_lock() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = true;
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    e.toggle();
    assert!(matches!(out.try_recv(), Ok(Message::Enter { .. })));
    drop(out);
    assert!(e.incoming(Instant::now(), Message::Lock, None).is_err());
    assert!(matches!(e.handoff, Handoff::None));
    assert_eq!(fake.lock().unwrap().locks, 1);
}

#[test]
fn failed_lock_notification_still_releases_injected_input() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = true;
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    deliver(&mut e, enter(12));
    drop(out);
    fake.lock().unwrap().locked = Some(true);
    assert!(e.poll_lock().is_err());
    assert!(matches!(e.handoff, Handoff::None));
    assert_eq!(fake.lock().unwrap().releases, 1);
}

#[test]
fn local_lock_with_sync_disabled_ends_sharing_and_blocks_both_directions() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = false;
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    deliver(&mut e, enter(9));
    fake.lock().unwrap().locked = Some(true);
    e.poll_lock().unwrap();
    assert!(matches!(e.handoff, Handoff::None));
    assert_eq!(fake.lock().unwrap().releases, 1);
    assert!(!e.polling_edges());
    e.toggle();
    deliver(&mut e, enter(10));
    assert!(matches!(e.handoff, Handoff::None));
    let messages: Vec<_> = out.try_iter().collect();
    assert!(messages.contains(&Message::Return { id: 9, at: None }));
    assert!(messages.contains(&Message::Denied { id: 10 }));
    assert!(!messages
        .iter()
        .any(|m| matches!(m, Message::Lock | Message::Enter { .. })));
    fake.lock().unwrap().locked = Some(false);
    e.poll_lock().unwrap();
    assert!(e.polling_edges());
    deliver(&mut e, enter(11));
    assert!(matches!(e.handoff, Handoff::Receiving(_)));
}

#[test]
fn a_desktop_without_pointer_tracking_uses_manual_handoffs_only() {
    let (mut e, _, out) = paired();
    assert!(e.polling_edges());
    e.snapshot.supports_edges = false;
    assert!(!e.polling_edges());
    e.command(Command::Toggle);
    assert!(matches!(out.try_recv(), Ok(Message::Enter { .. })));
    e.captured(Captured::Escape);
    assert!(matches!(out.try_recv(), Ok(Message::Stop { .. })));
}

#[test]
fn shortcut_cannot_override_a_layout_preview_or_missing_input_access() {
    let (mut e, _, out) = paired();
    e.command(Command::Dragging(true));
    e.captured(Captured::Hotkey);
    assert!(matches!(e.handoff, Handoff::None));
    assert!(out.try_recv().is_err());
    e.command(Command::Dragging(false));
    e.snapshot.permitted = false;
    e.captured(Captured::Hotkey);
    assert!(matches!(e.handoff, Handoff::None));
    assert!(out.try_recv().is_err());
    e.snapshot.permitted = true;
    e.captured(Captured::Hotkey);
    assert!(matches!(e.handoff, Handoff::Sending(_)));
}

#[test]
fn automatic_quit_and_handoff_are_exclusive_in_the_real_engine_queue() {
    use std::{env, fs, path::PathBuf, process};

    // Run the real shutdown path in a separate test process. Its exit watchdog
    // cannot terminate other tests and no live profile can see these requests.
    const PROFILE: &str = "SWITCHBOARD_TEST_QUIT_PROFILE";
    let Some(profile) = env::var_os(PROFILE) else {
        let root = env::temp_dir().join(format!("switchboard-quit-{}", rand::random::<u64>()));
        fs::create_dir(&root).unwrap();
        let result = process::Command::new(env::current_exe().unwrap())
            .arg("automatic_quit_and_handoff_are_exclusive_in_the_real_engine_queue")
            .arg("--nocapture")
            .env(PROFILE, &root)
            .env("APPDATA", &root)
            .env("HOME", &root)
            .env("XDG_CONFIG_HOME", &root)
            .output()
            .unwrap();
        let checked = root.join("passed").exists();
        fs::remove_dir_all(root).unwrap();
        assert!(result.status.success() && checked, "{result:?}");
        return;
    };
    let root = PathBuf::from(profile);
    let dir = crate::core::trust::dir().unwrap();
    assert!(root.starts_with(env::temp_dir()) && dir.starts_with(&root));
    fs::create_dir_all(&dir).unwrap();
    let quit = dir.join(format!("quit.{}", process::id()));
    let alive = dir.join(format!("alive.{}", process::id()));
    for update_first in [false, true] {
        for incoming in [false, true] {
            let (mut e, os, out) = paired();
            e.settings = Settings::load_from(Some(dir.clone()), true);
            e.settings.inputs = Inputs::Both;
            e.unsaved = true;
            let shared = e.shared.clone();
            fs::write(&quit, []).unwrap();
            fs::write(&alive, []).unwrap();
            let (tx, rx) = mpsc::channel();
            let handoff = if incoming {
                Msg::Net(e.generation, NetEvent::Message(Instant::now(), enter(42)))
            } else {
                Msg::Captured(Captured::Hotkey)
            };
            let mut events = [handoff, Msg::Updater(Request::Quit)];
            if update_first {
                events.reverse();
            }
            for event in events {
                tx.send(event).unwrap();
            }
            // Simulate the user closing the app if the update had to wait.
            tx.send(Msg::Ui(Command::Quit)).unwrap();
            e.run(rx);
            assert!(!alive.exists());
            assert_eq!(quit.exists(), !update_first);
            assert_eq!(shared.lock().unwrap().closing, update_first);
            let entered = if incoming {
                os.lock().unwrap().releases > 0
            } else {
                out.try_iter().any(|m| matches!(m, Message::Enter { .. }))
            };
            assert_eq!(entered, !update_first, "incoming = {incoming}");
        }
    }
    fs::write(root.join("passed"), []).unwrap();
}

#[test]
fn automatic_quit_defers_during_control_pairing_and_layout_edits() {
    let (mut e, _, _out) = paired();
    // Busy must short-circuit before the save or request-file claim. The
    // in-memory settings have no directory, so any attempted save would
    // clear unsaved and stop the request before touching the filesystem.
    assert!(!e.settings.writable_config());
    e.unsaved = true;
    let deferred = |e: &mut Engine| {
        assert!(e.updater(Request::Quit));
        assert!(e.unsaved);
        assert!(!e.snapshot.closing);
    };
    e.handoff = receiving(CENTER, Inputs::Both);
    deferred(&mut e);
    e.handoff = Handoff::None;
    e.confirming = true;
    deferred(&mut e);
    e.confirming = false;
    e.approved = true;
    deferred(&mut e);
    e.approved = false;
    e.dragging = true;
    deferred(&mut e);
    e.dragging = false;
    e.collision = Some(1);
    deferred(&mut e);
}

#[test]
fn unsupported_local_lock_cannot_be_enabled_by_peer_flags() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = true;
    fake.lock().unwrap().locked = None;
    e.poll_lock().unwrap();
    assert!(!e.snapshot.lock_supported);
    assert_eq!(e.features() & (FEATURE_LOCK | FEATURE_LOCK_ENABLED), 0);
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    deliver(&mut e, Message::Lock);
    assert_eq!(fake.lock().unwrap().locks, 0);
    assert!(!out.try_iter().any(|m| m == Message::Lock));
}

#[test]
fn pending_remote_lock_expires_and_reports_failure() {
    let (mut e, fake, out) = paired();
    e.settings.lock_together = true;
    deliver(&mut e, Message::Features(LOCK_OPT_IN));
    deliver(&mut e, Message::Lock);
    assert!(!e.polling_edges());
    fake.lock().unwrap().locked = Some(false);
    e.locked_by_peer = Some(Instant::now() - LOCK_TIMEOUT - Duration::from_secs(1));
    e.poll_lock().unwrap();
    assert!(e.polling_edges());
    assert!(e.locked_by_peer.is_none());
    assert_eq!(out.try_recv().unwrap(), Message::LockFailed);
    assert_eq!(e.snapshot.tone, Tone::Attention);
}
