//! Headless UI checks exercise the real widgets without opening a window,
//! registering shortcuts, changing OS settings or connecting to a peer.
use super::*;
use crate::core::{
    arrangement::{self, Machine},
    discovery::Nearby,
    proto::Display,
};

fn fixture(phase: Phase) -> (App, Snapshot, std::sync::mpsc::Receiver<Command>) {
    let screen = |x: i32, w, h| Display {
        x,
        y: 0,
        w,
        h,
        primary: x == 0,
    };
    let local = Machine {
        id: 1,
        name: "Desk".into(),
        displays: vec![
            screen(-3840, 3840, 2160),
            screen(0, 3440, 1440),
            screen(3440, 1920, 1080),
        ],
        scale_hint: 1.0,
        os: None,
    };
    let (handle, commands) = Handle::fixture(local);
    let mut s = handle.snapshot();
    s.phase = phase;
    s.discovery_available = true;
    s.nearby = vec![Nearby {
        name: Some("Laptop".into()),
        ip: Ipv4Addr::new(192, 168, 1, 37),
    }];
    if connected(phase) {
        let peer = Machine {
            id: 2,
            name: "Laptop".into(),
            displays: vec![screen(0, 1512, 982)],
            scale_hint: 2.0,
            os: None,
        };
        let doc = arrangement::initial_doc(&s.local, &peer, 1);
        s.seams = arrangement::seams(&doc, &s.local, &peer);
        s.peer = Some(peer);
        s.doc = Some(doc);
        s.remembered = true;
        s.connected_at = Some(Instant::now());
        s.status = "Move across an orange edge. Press Esc to return.".into();
        s.tone = engine::Tone::Success;
        s.peer_version = Some(env!("CARGO_PKG_VERSION").into());
        s.latency = Some(Duration::from_micros(2834));
    } else if matches!(phase, Phase::Confirm(_)) {
        s.status = "Only approve if both screens show the same six digits.".into();
        s.tone = engine::Tone::Attention;
    }
    let mut app = App::new(handle, None, false);
    app.phase_at = Instant::now() - Duration::from_secs(2);
    app.local = Some(Ipv4Addr::new(192, 168, 1, 2));
    (app, s, commands)
}

fn input(size: egui::Vec2, events: Vec<egui::Event>) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
        focused: true,
        events,
        ..Default::default()
    }
}

fn frame(
    app: &mut App,
    s: &Snapshot,
    ctx: &egui::Context,
    size: egui::Vec2,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    let mut output = ctx.run_ui(input(size, events), |ui| app.body(ui, s));
    output.textures_delta.clear();
    output
}

fn labels(output: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
    output
        .shapes
        .iter()
        .filter_map(|clipped| {
            if let egui::Shape::Text(t) = &clipped.shape {
                let bounds = t.visual_bounding_rect();
                if bounds.is_positive() && bounds.intersects(clipped.clip_rect) {
                    return Some((t.galley.text().to_owned(), bounds));
                }
            }
            None
        })
        .collect()
}

fn click(app: &mut App, s: &Snapshot, ctx: &egui::Context, target: &str) {
    let size = vec2(880.0, 620.0);
    let output = frame(app, s, ctx, size, vec![]);
    let text = labels(&output);
    let pos = text
        .iter()
        .rev()
        .find(|(label, _)| label == target)
        .unwrap_or_else(|| panic!("Missing {target} among {text:?}"))
        .1
        .center();
    for pressed in [true, false] {
        let events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            },
        ];
        let _ = frame(app, s, ctx, size, events);
    }
}

#[test]
fn pairing_selects_what_to_share_before_approving_that_exact_code() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let (mut app, s, rx) = fixture(Phase::Confirm(123_456));
    assert_eq!(app.pairing_clipboard, ClipboardMode::Off);
    click(&mut app, &s, &ctx, "Text only");
    assert_eq!(app.pairing_clipboard, ClipboardMode::Text);
    assert!(rx.try_recv().is_err());
    click(&mut app, &s, &ctx, "Codes match");
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)),
        Ok(Command::Approve {
            code: 123_456,
            clipboard: ClipboardMode::Text,
        })
    ));
}

#[test]
fn near_devices_and_manual_setup_are_separate_from_pairing() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let (mut app, s, rx) = fixture(Phase::Idle);
    click(&mut app, &s, &ctx, "Manual setup");
    assert!(app.manual && rx.try_recv().is_err());
    click(&mut app, &s, &ctx, "Hide manual setup");
    assert!(!app.manual);
    click(&mut app, &s, &ctx, "Connect");
    let next = || rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(next(), Command::SetAddresses { .. }));
    assert!(matches!(next(), Command::Connect(ip) if ip == s.nearby[0].ip));
}

#[test]
fn an_adapter_change_invalidates_firewall_results_even_when_the_ip_is_reused() {
    let (mut app, mut s, _) = fixture(Phase::Idle);
    let ip = Ipv4Addr::new(192, 168, 1, 2);
    s.addresses = vec![crate::core::discovery::Address::fixture("Ethernet", ip)];
    app.sync_selection(&s);
    let generation = {
        let mut fw = app.firewall.lock().unwrap();
        fw.checked_at = Some(Instant::now());
        fw.generation
    };
    app.sync_selection(&s);
    assert_eq!(app.firewall.lock().unwrap().generation, generation);
    s.addresses[0].name = "Wi-Fi".into();
    app.sync_selection(&s);
    let fw = app.firewall.lock().unwrap();
    assert_ne!(generation, fw.generation);
    assert!(fw.checked_at.is_none());
}

#[test]
fn copied_diagnostics_exclude_device_names_addresses_codes_and_free_form_status() {
    let (_, mut s, _) = fixture(Phase::Confirm(123_456));
    s.status = "A unique private status".into();
    s.local.name = "local-secret".into();
    s.peer_name = "remote-secret".into();
    s.peer_address = "192.168.0.27".into();
    s.local_address = "10.0.0.9".into();
    s.clipboard_notice = Some("private clipboard notice");
    let report = diagnostics::lines(&s, None);
    let text = format!("{report:?}");
    for private in [
        "secret", "private", "192.168.", "10.0.0.9", "123456", "123 456",
    ] {
        assert!(!text.contains(private));
    }
    assert!(text.contains("Pairing") && text.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn receiving_input_explains_which_keyboard_owns_escape() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let (mut app, s, _) = fixture(Phase::Receiving(Inputs::Both));
    let output = frame(&mut app, &s, &ctx, vec2(660.0, 590.0), vec![]);
    let text = labels(&output);
    for required in ["Stop receiving", "Esc", "on sender"] {
        assert!(
            text.iter().any(|(label, _)| label == required),
            "{required}"
        );
    }
}

#[test]
fn close_never_hides_an_unreachable_window() {
    let (app, mut s, _) = fixture(Phase::Idle);
    s.close_to_tray = true;
    assert!(!app.can_hide(&s));
    if cfg!(target_os = "linux") {
        assert!(matches!(
            App::background_window(),
            egui::ViewportCommand::Minimized(true)
        ));
    }
}

#[test]
fn settings_and_connection_actions_fit_the_smallest_window() {
    for phase in [Phase::Idle, Phase::Confirm(123_456), Phase::Ready] {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let (mut app, s, _) = fixture(phase);
        let size = vec2(660.0, 590.0);
        for page in std::iter::once(None).chain(Page::ALL.map(Some)) {
            app.settings = page.is_some();
            if let Some(page) = page {
                app.page = page;
            }
            let _ = frame(&mut app, &s, &ctx, size, vec![]);
            let output = frame(&mut app, &s, &ctx, size, vec![]);
            let text = labels(&output);
            assert!(text
                .iter()
                .any(|(t, _)| t == if page.is_some() { "Done" } else { "Settings" }));
            if page.is_none() {
                let expected = match phase {
                    Phase::Idle => "Make visible",
                    Phase::Confirm(_) => "Codes match",
                    _ => "Share input",
                };
                assert!(
                    text.iter().any(|(t, _)| t == expected),
                    "{expected}: {text:?}"
                );
            }
            for (t, bounds) in text {
                assert!(
                    bounds.left() >= -1.0 && bounds.right() <= size.x + 1.0,
                    "{phase:?} {page:?} {t:?} out of bounds {bounds:?}"
                );
            }
        }
    }
}
