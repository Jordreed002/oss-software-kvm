//! Synthetic desktop geometry and egui events. No network, capture or OS input.

use super::*;
use crate::core::proto::{Doc, Inputs};
use egui::{Event, PointerButton};

fn screen(x: i32, y: i32, w: i32, h: i32) -> Display {
    Display {
        x,
        y,
        w,
        h,
        primary: x == 0 && y == 0,
    }
}

fn machine(id: u64, displays: Vec<Display>) -> Machine {
    Machine {
        id,
        displays,
        name: format!("Device {id}"),
        scale_hint: 1.0,
        os: None,
    }
}

fn group<'a>(machine: &'a Machine, doc: &Doc) -> Group<'a> {
    Group {
        machine,
        name: &machine.name,
        remote: machine.id == 2,
        numbers: display_numbers(&machine.displays),
        placement: *doc.placement(machine.id).unwrap(),
    }
}

fn view() -> View {
    View {
        origin: (0.0, 0.0),
        offset: pos2(100.0, 100.0),
        scale: 0.125,
    }
}

fn button(pos: Pos2, pressed: bool) -> Event {
    Event::PointerButton {
        pos,
        pressed,
        button: PointerButton::Primary,
        modifiers: Default::default(),
    }
}

#[test]
fn numbers_follow_native_positions_and_gaps_are_not_drag_handles() {
    let local = machine(1, vec![screen(0, 0, 800, 600)]);
    let peer = machine(
        2,
        vec![
            screen(0, 0, 800, 600),
            screen(-800, 0, 800, 600),
            screen(0, -600, 800, 600),
        ],
    );
    let doc = arrangement::initial_doc(&local, &peer, 1);
    let remote = group(&peer, &doc);
    assert_eq!(remote.numbers, [3, 1, 2]);
    assert!(remote.contains(view(), view().native(remote.placement, (400, -300))));
    assert!(!remote.contains(view(), view().native(remote.placement, (-400, -300))));
}

#[test]
fn three_displays_move_and_resize_with_a_valid_seam() {
    let local = machine(1, vec![screen(0, 0, 800, 600), screen(800, 0, 800, 600)]);
    let peer = machine(2, vec![screen(0, 0, 800, 600)]);
    let mut doc = arrangement::initial_doc(&local, &peer, 1);
    let here = group(&local, &doc);
    let there = group(&peer, &doc);
    let from = view().native(there.placement, (400, 300));
    let to = view().native(here.placement, (400, 900));
    let ctx = egui::Context::default();
    let mut map = Map::default();
    let (engine, commands) = Handle::fixture(local.clone());
    for events in [
        vec![Event::PointerMoved(from)],
        vec![button(from, true)],
        vec![Event::PointerMoved(to)],
        vec![button(to, false)],
    ] {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            let response = ui.allocate_response(vec2(600.0, 400.0), Sense::click_and_drag());
            map.interact(&response, view(), &here, &there, &engine);
        });
        output.textures_delta.clear();
    }
    drop(engine);
    let sent: Vec<_> = commands.into_iter().collect();
    let [Command::Dragging(true), Command::PlacePeer(moved), Command::Dragging(false)] =
        sent.as_slice()
    else {
        panic!("Expected one move bracketed by a pause and resume");
    };
    assert_eq!((moved.x, moved.y), (0.0, 600.0));
    *doc.placement_mut(peer.id).unwrap() = *moved;
    let resized = resize(&here, &group(&peer, &doc), 100.0).unwrap();
    assert!(resized.scale > 1.0);
    *doc.placement_mut(peer.id).unwrap() = resized;
    let remote = group(&peer, &doc);
    assert!(!remote.rects().any(|r| here.rects().any(|l| l.overlaps(&r))));
    assert!(arrangement::seams(&doc, &local, &peer)
        .iter()
        .any(|s| s.local == 0 && s.side == Side::Bottom));
}

#[test]
fn toolbar_and_preview_only_emit_the_requested_commands() {
    let (engine, commands) = Handle::fixture(machine(1, vec![screen(0, 0, 800, 600)]));
    let mut s = engine.snapshot();
    let peer = machine(2, vec![screen(0, 0, 800, 600)]);
    let doc = arrangement::initial_doc(&s.local, &peer, 1);
    s.seams = arrangement::seams(&doc, &s.local, &peer);
    s.peer = Some(peer);
    s.doc = Some(doc);
    s.phase = Phase::Ready;
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let frame = |map: &mut Map, s: &Snapshot, events| {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(412.0, 520.0))),
                events,
                ..Default::default()
            },
            |ui| map.show(ui, s, &engine, true, None),
        );
        output.textures_delta.clear();
        output
    };
    let click = |map: &mut Map, s: &Snapshot, label: &str| {
        let out = frame(map, s, vec![]);
        let pos = out
            .shapes
            .iter()
            .find_map(|sh| match &sh.shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("Missing button {label}"));
        frame(map, s, vec![Event::PointerMoved(pos), button(pos, true)]);
        frame(map, s, vec![button(pos, false)]);
    };
    let mut map = Map::default();
    click(&mut map, &s, "Undo last move"); // disabled
    click(&mut map, &s, "Reset layout");
    s.can_undo = true;
    click(&mut map, &s, "Undo last move");
    click(&mut map, &s, "Test edge");
    let out = frame(&mut map, &s, vec![]);
    let seam = out
        .shapes
        .iter()
        .find_map(|sh| match &sh.shape {
            egui::Shape::LineSegment {
                points: [a, b],
                stroke,
            } if a.x == b.x && stroke.width > 3.0 => Some(a.lerp(*b, 0.5)),
            _ => None,
        })
        .unwrap();
    let out = frame(&mut map, &s, vec![Event::PointerMoved(seam)]);
    assert!(out.shapes.iter().any(|sh| matches!(&sh.shape,
        egui::Shape::Text(t) if t.galley.text().contains("Other computer 1"))));
    click(&mut map, &s, "End test");
    click(&mut map, &s, "Test edge");
    frame(
        &mut map,
        &s,
        vec![Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        }],
    );
    assert!(matches!(map.action, Action::Idle));
    click(&mut map, &s, "Test edge");
    map.cancel(&engine);
    map.cancel(&engine);
    drop(engine);
    let sent: Vec<_> = commands.into_iter().collect();
    assert!(matches!(
        sent.as_slice(),
        [
            Command::ResetLayout,
            Command::UndoLayout,
            Command::Dragging(true),
            Command::Dragging(false),
            Command::Dragging(true),
            Command::Dragging(false),
            Command::Dragging(true),
            Command::Dragging(false)
        ]
    ));
}

#[test]
fn outgoing_edge_color_requires_an_available_pointer() {
    let (engine, _) = Handle::fixture(machine(1, vec![]));
    let mut ready = engine.snapshot();
    ready.phase = Phase::Ready;
    ready.inputs = Inputs::Both;
    assert!(edge_hint(&ready, false, false).0);
    assert!(!edge_hint(&ready, true, false).0);
    assert!(!edge_hint(&ready, false, true).0);
    for disable in [
        (|s: &mut Snapshot| s.inputs = Inputs::Keyboard) as fn(&mut Snapshot),
        |s| s.stay_here = true,
        |s| s.peer_locked = true,
        |s| s.local_locked = true,
        |s| s.permitted = false,
    ] {
        let mut s = ready.clone();
        disable(&mut s);
        assert!(!edge_hint(&s, false, false).0);
    }
}

#[test]
fn typing_follows_the_active_keyboard_only() {
    assert!(!types_on_peer(Phase::Ready));
    for inputs in Inputs::ALL {
        assert_eq!(types_on_peer(Phase::Sending(inputs)), inputs.keys());
        assert!(!types_on_peer(Phase::Receiving(inputs)));
    }
}

#[test]
fn test_edge_maps_each_side_with_negative_origins_and_different_scales() {
    let local = machine(1, vec![screen(-400, -300, 800, 600)]);
    let peer = machine(2, vec![screen(-100, -50, 400, 200)]);
    let mut doc = arrangement::initial_doc(&local, &peer, 1);
    let here = group(&local, &doc);
    for (side, x, y) in [
        (Side::Left, -1000.0, 0.0),
        (Side::Right, 600.0, 0.0),
        (Side::Top, 0.0, -600.0),
        (Side::Bottom, 0.0, 400.0),
    ] {
        *doc.placement_mut(2).unwrap() = Placement {
            machine: 2,
            scale: 2.0,
            x,
            y,
        };
        let there = group(&peer, &doc);
        let seams = arrangement::seams(&doc, &local, &peer);
        assert_eq!(seams.len(), 1);
        let seam = seams[0];
        assert_eq!(seam.side, side);
        let [a, b] = view().segment(&local.displays[0], here.placement, side, seam.local_range);
        let (lo, hi) = seam.local_range;
        for (pt, along) in [(a, lo), (a.lerp(b, 0.5), (lo + hi) / 2), (b, hi - 1)] {
            let hit = preview::route(view(), &here, &there, &seams, pt).unwrap();
            assert_eq!(hit.entry, seam.cross(along, &peer.displays[0], 4));
        }
        assert!(preview::route(view(), &here, &there, &seams, view().pos(0.0, 0.0)).is_none());
    }
}

#[test]
fn test_edge_uses_the_right_destination_on_a_split_edge() {
    let local = machine(1, vec![screen(0, 0, 800, 1200)]);
    let peer = machine(2, vec![screen(0, 0, 800, 600), screen(0, 600, 800, 600)]);
    let doc = arrangement::initial_doc(&local, &peer, 1);
    let here = group(&local, &doc);
    let there = group(&peer, &doc);
    let seams = arrangement::seams(&doc, &local, &peer);
    for (y, n) in [(200, 1), (599, 1), (600, 2), (900, 2)] {
        let pos = view().pos(800.0, y as f64);
        let route = preview::route(view(), &here, &there, &seams, pos).unwrap();
        assert_eq!(route.peer_number, n);
        assert_eq!(route.entry, (4, y));
    }
}

#[test]
fn peer_only_extension_maps_back_to_a_real_local_pixel() {
    let local = machine(1, vec![screen(0, 0, 800, 600)]);
    let peer = machine(2, vec![screen(0, 0, 800, 1200)]);
    let doc = arrangement::initial_doc(&local, &peer, 1);
    let here = group(&local, &doc);
    let there = group(&peer, &doc);
    let seams = arrangement::seams(&doc, &local, &peer);
    // The peer's edge starts 300 world units above this display.
    let pos = view().pos(800.0, -150.0);
    let route = preview::route(view(), &here, &there, &seams, pos).unwrap();
    assert_eq!(route.entry, seams[0].cross(75, &peer.displays[0], 4));
}

#[test]
fn identify_requests_inactive_click_through_windows_at_matching_positions() {
    let local = machine(1, vec![screen(0, 0, 800, 600), screen(-800, 0, 800, 600)]);
    let peer = machine(2, vec![screen(0, 0, 800, 600)]);
    let doc = arrangement::initial_doc(&local, &peer, 1);
    let here = group(&local, &doc);
    let ctx = egui::Context::default();
    ctx.set_embed_viewports(false);
    let mut output = ctx.run_ui(Default::default(), |ui| {
        identify::show(ui, &here, Instant::now() + Duration::from_secs(4));
    });
    output.textures_delta.clear();
    // A Wayland session gets an explanation instead of misplaced windows.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|s| s.eq_ignore_ascii_case("wayland"))
    {
        assert_eq!(output.viewport_output.len(), 1);
        return;
    }
    assert_eq!(output.viewport_output.len(), 3);
    for (number, x) in [(1_usize, -400.0), (2, 400.0)] {
        let id = egui::ViewportId::from_hash_of(("switchboard-identify", number));
        let badge = &output.viewport_output[&id].builder;
        assert_eq!(badge.active, Some(false));
        assert_eq!(badge.mouse_passthrough, Some(true));
        assert_eq!(badge.taskbar, Some(false));
        assert_eq!(badge.override_redirect, Some(true));
        assert_eq!(badge.decorations, Some(false));
        let center = badge.position.unwrap() + badge.inner_size.unwrap() * 0.5;
        assert_eq!(center, pos2(x, 300.0));
    }
    // Omitting badges on the next parent pass retires the viewports.
    let mut ended = ctx.run_ui(Default::default(), |_| {});
    ended.textures_delta.clear();
    assert_eq!(ended.viewport_output.len(), 1);
}
