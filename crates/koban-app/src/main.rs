// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Desktop application entrypoint (`dcr-koban`) bridging live `dcr-purse`
//! sessions (`PurseSession`), the Multi-Wallet Launcher, SPV background
//! notifications, and the Slint UI (`koban-ui`).

use std::cell::RefCell;
use std::rc::Rc;
use std::thread;

use crossbeam_channel::{Sender, bounded};
use koban_core::{
    AccountRole, GeneratedSeed, MockWalletEngine, NetworkKind, ProposalStatus, PurseSession,
    SyncBackendMode, ThemeMode, TicketStatus, TorMode, TxKind, VoteChoice, WalletEntry,
    WalletRegistry, WalletSnapshot,
};
use koban_ui::{
    AccountRow, AgendaRow, MainWindow, ProposalRow, TSpendRow, Theme, TicketRow, TxRow,
    WalletListItem,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

enum ActiveBackend {
    None,
    Demo(Box<MockWalletEngine>),
    Live(Box<PurseSession>),
}

struct AppState {
    registry: WalletRegistry,
    wallets: Vec<WalletEntry>,
    pending_seed: Option<GeneratedSeed>,
    backend: ActiveBackend,
    spv_notify_tx: Sender<()>,
}

impl AppState {
    fn new(spv_notify_tx: Sender<()>) -> Self {
        let registry = WalletRegistry::new(WalletRegistry::default_data_dir());
        let wallets = registry.list_wallets();
        let pending_seed = GeneratedSeed::generate().ok();
        Self {
            registry,
            wallets,
            pending_seed,
            backend: ActiveBackend::None,
            spv_notify_tx,
        }
    }

    fn refresh_wallet_list(&mut self) {
        self.wallets = self.registry.list_wallets();
    }

    fn snapshot(&self) -> Option<WalletSnapshot> {
        match &self.backend {
            ActiveBackend::None => None,
            ActiveBackend::Demo(mock) => Some(mock.snapshot().clone()),
            ActiveBackend::Live(live) => Some(live.snapshot()),
        }
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = MainWindow::new()?;
    let (spv_tx, spv_rx) = bounded::<()>(8);
    let state = Rc::new(RefCell::new(AppState::new(spv_tx)));

    sync_launcher(&ui, &state.borrow());
    wire_callbacks(&ui, &state);

    // Bridge background `purse-spv::Notifications` onto the Slint UI event loop.
    let ui_weak = ui.as_weak();
    let state_weak = Rc::downgrade(&state);
    // Use a lightweight relay thread that schedules UI refresh via `invoke_from_event_loop`.
    let (refresh_tx, refresh_rx) = bounded::<()>(4);
    let ui_weak_relay = ui_weak.clone();
    thread::Builder::new()
        .name("koban-ui-notify".to_string())
        .spawn(move || {
            while spv_rx.recv().is_ok() {
                let _ = refresh_tx.try_send(());
                let w = ui_weak_relay.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w.upgrade() {
                        // Signal timer/property check below; handled via callback timer.
                        let _ = win;
                    }
                });
            }
        })
        .ok();

    // Periodic 250ms poll of `refresh_rx` on the Slint main thread keeps
    // `Rc<RefCell<AppState>>` strictly single-threaded while reflecting live SPV
    // progress immediately.
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_millis(250),
        move || {
            let mut dirty = false;
            while refresh_rx.try_recv().is_ok() {
                dirty = true;
            }
            if dirty
                && let (Some(win), Some(st)) = (ui_weak.upgrade(), state_weak.upgrade())
                && let Some(snap) = st.borrow().snapshot()
            {
                sync_ui(&win, &snap);
            }
        },
    );

    ui.run()
}

fn wire_callbacks(ui: &MainWindow, state: &Rc<RefCell<AppState>>) {
    // Open Interactive Demo
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_demo(move || {
            let mut s = st.borrow_mut();
            s.backend = ActiveBackend::Demo(Box::new(MockWalletEngine::new()));
            if let Some(w) = ui_weak.upgrade() {
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap);
                }
                w.set_has_active_wallet(true);
                w.set_launcher_error(SharedString::new());
                w.set_show_launcher(false);
                show_toast(&w, "Interactive Demo loaded (mock data)", false);
            }
        });
    }

    // Open Existing Real Wallet
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_wallet(move |idx| {
            let mut s = st.borrow_mut();
            let entry = usize::try_from(idx)
                .ok()
                .and_then(|i| s.wallets.get(i).cloned());
            let Some(entry) = entry else {
                return;
            };
            // Drop any previously open session first so redb lock releases cleanly.
            s.backend = ActiveBackend::None;
            let notify = Some(s.spv_notify_tx.clone());
            match PurseSession::open_existing(entry, true, notify) {
                Ok(session) => {
                    let name = session.entry().name.clone();
                    s.backend = ActiveBackend::Live(Box::new(session));
                    if let Some(w) = ui_weak.upgrade() {
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap);
                        }
                        w.set_has_active_wallet(true);
                        w.set_launcher_error(SharedString::new());
                        w.set_show_launcher(false);
                        show_toast(&w, &format!("Opened \"{name}\" — SPV sync started"), false);
                    }
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Regenerate 33-word Seed
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_regenerate_seed(move || {
            let mut s = st.borrow_mut();
            s.pending_seed = GeneratedSeed::generate().ok();
            if let Some(w) = ui_weak.upgrade() {
                sync_launcher(&w, &s);
            }
        });
    }

    // Create New Real Wallet (`wallet.redb` + live SPV sync)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_create_wallet(move |name, net_code, word1, word2, pass1, pass2| {
            let mut s = st.borrow_mut();
            let Some(ref seed) = s.pending_seed else {
                if let Some(w) = ui_weak.upgrade() {
                    w.set_launcher_error("Seed generator unavailable".into());
                }
                return;
            };

            let (i1, i2) = seed.verify_indices;
            let expected1 = seed.words.get(i1 - 1).map(String::as_str).unwrap_or("");
            let expected2 = seed.words.get(i2 - 1).map(String::as_str).unwrap_or("");
            if !word1.trim().eq_ignore_ascii_case(expected1)
                || !word2.trim().eq_ignore_ascii_case(expected2)
            {
                if let Some(w) = ui_weak.upgrade() {
                    w.set_launcher_error(
                        format!(
                            "Seed confirmation mismatch — double-check word #{i1} and word #{i2}"
                        )
                        .into(),
                    );
                }
                return;
            }
            if pass1 != pass2 {
                if let Some(w) = ui_weak.upgrade() {
                    w.set_launcher_error("Private passphrases do not match".into());
                }
                return;
            }

            let seed_bytes = seed.bytes.as_bytes().to_vec();
            let net = NetworkKind::from_ui_code(net_code);
            let notify = Some(s.spv_notify_tx.clone());
            s.backend = ActiveBackend::None;

            match PurseSession::create_new(
                &s.registry,
                name.as_str(),
                net,
                &seed_bytes,
                pass1.as_bytes(),
                true,
                notify,
            ) {
                Ok(session) => {
                    let wallet_name = session.entry().name.clone();
                    s.backend = ActiveBackend::Live(Box::new(session));
                    s.refresh_wallet_list();
                    s.pending_seed = GeneratedSeed::generate().ok();
                    if let Some(w) = ui_weak.upgrade() {
                        sync_launcher(&w, &s);
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap);
                        }
                        w.set_has_active_wallet(true);
                        w.set_launcher_error(SharedString::new());
                        w.set_show_launcher(false);
                        show_toast(
                            &w,
                            &format!(
                                "Created \"{wallet_name}\" on {} — SPV sync active",
                                net.display_name()
                            ),
                            false,
                        );
                    }
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Restore Wallet from Seed
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_restore_wallet(move |name, net_code, seed_input, birthday_str, pass1, pass2| {
            if pass1 != pass2 {
                if let Some(w) = ui_weak.upgrade() {
                    w.set_launcher_error("Private passphrases do not match".into());
                }
                return;
            }
            let birthday_height = if birthday_str.trim().is_empty() {
                None
            } else {
                match birthday_str.trim().parse::<u32>() {
                    Ok(h) => Some(h),
                    Err(_) => {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(
                                "Birthday height must be a positive block number".into(),
                            );
                        }
                        return;
                    }
                }
            };

            let mut s = st.borrow_mut();
            let net = NetworkKind::from_ui_code(net_code);
            let notify = Some(s.spv_notify_tx.clone());
            s.backend = ActiveBackend::None;

            match PurseSession::restore_from_seed(
                &s.registry,
                name.as_str(),
                net,
                seed_input.as_str(),
                pass1.as_bytes(),
                birthday_height,
                true,
                notify,
            ) {
                Ok(session) => {
                    let wallet_name = session.entry().name.clone();
                    s.backend = ActiveBackend::Live(Box::new(session));
                    s.refresh_wallet_list();
                    if let Some(w) = ui_weak.upgrade() {
                        sync_launcher(&w, &s);
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap);
                        }
                        w.set_has_active_wallet(true);
                        w.set_launcher_error(SharedString::new());
                        w.set_show_launcher(false);
                        show_toast(
                            &w,
                            &format!("Restored \"{wallet_name}\" — discovering accounts via SPV"),
                            false,
                        );
                    }
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Create Watch-Only Wallet
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_create_watch_only(move |name, net_code, xpub| {
            let mut s = st.borrow_mut();
            let net = NetworkKind::from_ui_code(net_code);
            let notify = Some(s.spv_notify_tx.clone());
            s.backend = ActiveBackend::None;

            match PurseSession::create_watch_only(
                &s.registry,
                name.as_str(),
                net,
                xpub.as_str(),
                true,
                notify,
            ) {
                Ok(session) => {
                    let wallet_name = session.entry().name.clone();
                    s.backend = ActiveBackend::Live(Box::new(session));
                    s.refresh_wallet_list();
                    if let Some(w) = ui_weak.upgrade() {
                        sync_launcher(&w, &s);
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap);
                        }
                        w.set_has_active_wallet(true);
                        w.set_launcher_error(SharedString::new());
                        w.set_show_launcher(false);
                        show_toast(
                            &w,
                            &format!("Created watch-only wallet \"{wallet_name}\""),
                            false,
                        );
                    }
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Theme toggle
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_light_mode(move |light| {
            let theme = if light {
                ThemeMode::WashiInk
            } else {
                ThemeMode::ObsidianGold
            };
            let mut s = st.borrow_mut();
            match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.set_theme(theme),
                ActiveBackend::Live(live) => live.set_theme(theme),
                ActiveBackend::None => {}
            }
            if let Some(w) = ui_weak.upgrade() {
                w.global::<Theme>().set_light_mode(light);
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap);
                }
            }
        });
    }

    // Hide balances toggle
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_hide_balances(move || {
            let mut s = st.borrow_mut();
            match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.toggle_hide_balances(),
                ActiveBackend::Live(live) => live.toggle_hide_balances(),
                ActiveBackend::None => {}
            }
            if let Some(w) = ui_weak.upgrade()
                && let Some(snap) = s.snapshot()
            {
                sync_ui(&w, &snap);
            }
        });
    }

    // Lock / Unlock button
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_lock(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.toggle_lock();
                    sync_ui(&w, mock.snapshot());
                    show_toast(&w, msg, false);
                }
                ActiveBackend::Live(live) => {
                    if live.snapshot().locked {
                        w.set_show_unlock_modal(true);
                    } else {
                        let msg = live.lock();
                        sync_ui(&w, &live.snapshot());
                        show_toast(&w, msg, false);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Submit Passphrase Unlock Modal
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_submit_unlock(move |pass| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Live(ref live) = s.backend {
                match live.unlock(pass.as_str()) {
                    Ok(msg) => {
                        w.set_show_unlock_modal(false);
                        sync_ui(&w, &live.snapshot());
                        show_toast(&w, msg, false);
                    }
                    Err(err) => {
                        show_toast(&w, &err, true);
                    }
                }
            }
        });
    }

    // Send DCR
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_send_dcr(move |addr, amt| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.send_dcr(addr.as_str(), amt.as_str());
                    sync_ui(&w, mock.snapshot());
                    match res {
                        Ok(msg) => show_toast(&w, &msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(_) => {
                    show_toast(
                        &w,
                        "Live transaction authoring & broadcast lands in Milestone M2",
                        false,
                    );
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Receive address rotation & copy
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_new_receive_address(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.next_receive_address()),
                ActiveBackend::Live(live) => live.next_receive_address(),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap);
            }
            match res {
                Ok(addr) => show_toast(&w, &format!("Derived fresh address {addr}"), false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_copy_address(move || {
            if let (Some(w), Some(snap)) = (ui_weak.upgrade(), st.borrow().snapshot()) {
                show_toast(&w, &format!("Receive address: {}", snap.receive_address), false);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_export_csv(move || {
            if let Some(w) = ui_weak.upgrade() {
                show_toast(&w, "CSV ledger export lands in Milestone M2", false);
            }
        });
    }

    // Staking callbacks
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_auto_staking(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.toggle_auto_staking();
                    sync_ui(&w, mock.snapshot());
                    show_toast(&w, msg, false);
                }
                ActiveBackend::Live(_) => {
                    show_toast(&w, "Live Auto-Staking & VSP hub lands in Milestone M4", false);
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_apply_liquid_reserve(move |val| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Demo(mock) = &mut s.backend {
                let res = mock.set_liquid_reserve(val.as_str());
                sync_ui(&w, mock.snapshot());
                match res {
                    Ok(msg) => show_toast(&w, &msg, false),
                    Err(err) => show_toast(&w, &err, true),
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_buy_ticket_now(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.buy_ticket_now();
                    sync_ui(&w, mock.snapshot());
                    match res {
                        Ok(msg) => show_toast(&w, &msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(_) => {
                    show_toast(&w, "Live ticket purchasing lands in Milestone M4", false);
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_sync_vsps(move || {
            if let Some(w) = ui_weak.upgrade() {
                show_toast(&w, "VSP registry & ticket sync lands in Milestone M4", false);
            }
        });
    }

    // Privacy callbacks
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_auto_mix(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.toggle_auto_mix();
                    sync_ui(&w, mock.snapshot());
                    show_toast(&w, msg, false);
                }
                ActiveBackend::Live(_) => {
                    show_toast(&w, "Live one-click StakeShuffle mixing lands in Milestone M3", false);
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_mix_pause(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Demo(mock) = &mut s.backend {
                let msg = mock.toggle_mix_pause();
                sync_ui(&w, mock.snapshot());
                show_toast(&w, msg, false);
            }
        });
    }

    // Governance callbacks
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_vote_proposal(move |idx, choice_code| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Demo(mock) = &mut s.backend {
                let res = usize::try_from(idx)
                    .map_err(|_| "Invalid proposal index".to_string())
                    .and_then(|i| mock.vote_proposal(i, decode_vote_choice(choice_code)));
                sync_ui(&w, mock.snapshot());
                match res {
                    Ok(msg) => show_toast(&w, &msg, false),
                    Err(err) => show_toast(&w, &err, true),
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_vote_agenda(move |idx, choice_code| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Demo(mock) = &mut s.backend {
                let res = usize::try_from(idx)
                    .map_err(|_| "Invalid agenda index".to_string())
                    .and_then(|i| mock.vote_agenda(i, decode_vote_choice(choice_code)));
                sync_ui(&w, mock.snapshot());
                match res {
                    Ok(msg) => show_toast(&w, &msg, false),
                    Err(err) => show_toast(&w, &err, true),
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_vote_tspend(move |idx, choice_code| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Demo(mock) = &mut s.backend {
                let res = usize::try_from(idx)
                    .map_err(|_| "Invalid treasury spend index".to_string())
                    .and_then(|i| mock.vote_tspend(i, decode_vote_choice(choice_code)));
                sync_ui(&w, mock.snapshot());
                match res {
                    Ok(msg) => show_toast(&w, &msg, false),
                    Err(err) => show_toast(&w, &err, true),
                }
            }
        });
    }

    // Accounts callbacks
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_create_account(move |name| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.create_account(name.as_str()),
                ActiveBackend::Live(live) => live.create_account(name.as_str()),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_copy_xpub(move |acct_name| {
            if let Some(w) = ui_weak.upgrade() {
                show_toast(&w, &format!("Account \"{acct_name}\" selected"), false);
            }
        });
    }

    // Tools callbacks (live verified .redb backup, validate address, sign message!)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_run_verified_backup(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.run_verified_backup()),
                ActiveBackend::Live(live) => live.run_verified_backup(),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_validate_address(move |addr| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &s.backend {
                ActiveBackend::Live(live) => live.validate_address(addr.as_str()),
                ActiveBackend::Demo(_) => {
                    let trimmed = addr.trim();
                    if trimmed.len() >= 10 && trimmed.starts_with('D') {
                        Ok(format!("Valid Mainnet P2PKH Decred address ({trimmed})"))
                    } else {
                        Err("Invalid Decred address format".to_string())
                    }
                }
                ActiveBackend::None => return,
            };
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_sign_message(move |addr, msg| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &s.backend {
                ActiveBackend::Live(live) => live.sign_message(addr.as_str(), msg.as_str()),
                ActiveBackend::Demo(_) => {
                    if addr.trim().is_empty() || msg.trim().is_empty() {
                        Err("Enter both a wallet address and a message to sign".to_string())
                    } else {
                        Ok("Signed message (demo preview)".to_string())
                    }
                }
                ActiveBackend::None => return,
            };
            match res {
                Ok(ok) => show_toast(&w, &ok, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_optimize_utxos(move || {
            if let Some(w) = ui_weak.upgrade() {
                show_toast(&w, "UTXO consolidation wiring lands in Milestone M2", false);
            }
        });
    }

    // Settings callbacks
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_sync_mode(move |code| {
            let mode = match code {
                1 => SyncBackendMode::ManagedDcroxide,
                2 => SyncBackendMode::ExternalRpc,
                _ => SyncBackendMode::Spv,
            };
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.set_sync_mode(mode);
                    sync_ui(&w, mock.snapshot());
                    show_toast(&w, msg, false);
                }
                ActiveBackend::Live(_) => {
                    show_toast(
                        &w,
                        "Managed dcroxide full-node supervision lands in Milestone M6",
                        false,
                    );
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_tor_mode(move |code| {
            let mode = match code {
                1 => TorMode::BuiltInArti,
                2 => TorMode::ExternalSocks5,
                _ => TorMode::Direct,
            };
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let msg = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.set_tor_mode(mode),
                ActiveBackend::Live(live) => live.set_tor_mode(mode),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap);
            }
            show_toast(&w, msg, false);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_strict_privacy(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let msg = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.toggle_strict_privacy(),
                ActiveBackend::Live(live) => live.toggle_strict_privacy(),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap);
            }
            show_toast(&w, msg, false);
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_dismiss_toast(move || {
            if let Some(w) = ui_weak.upgrade() {
                w.set_toast_message(SharedString::new());
            }
        });
    }
}

fn sync_launcher(ui: &MainWindow, state: &AppState) {
    let items: Vec<WalletListItem> = state
        .wallets
        .iter()
        .map(|w| WalletListItem {
            slug: w.slug.clone().into(),
            name: w.name.clone().into(),
            network_label: w.network.display_name().into(),
            network_code: w.network.ui_code(),
            watch_only: w.watch_only,
        })
        .collect();
    ui.set_available_wallets(ModelRc::new(VecModel::from(items)));
    if let Some(ref seed) = state.pending_seed {
        ui.set_generated_mnemonic(seed.mnemonic.clone().into());
        ui.set_verify_idx_1(seed.verify_indices.0 as i32);
        ui.set_verify_idx_2(seed.verify_indices.1 as i32);
    }
}

fn show_toast(ui: &MainWindow, message: &str, is_error: bool) {
    ui.set_toast_is_error(is_error);
    ui.set_toast_message(message.into());
}

fn decode_vote_choice(code: i32) -> VoteChoice {
    match code {
        1 => VoteChoice::Yes,
        2 => VoteChoice::No,
        _ => VoteChoice::Abstain,
    }
}

fn sync_ui(ui: &MainWindow, snap: &WalletSnapshot) {
    ui.global::<Theme>()
        .set_light_mode(snap.theme == ThemeMode::WashiInk);

    ui.set_wallet_name(snap.wallet_name.clone().into());
    ui.set_wallet_locked(snap.locked);
    ui.set_hide_balances(snap.hide_balances);

    let total = snap.balances.total();
    ui.set_total_balance(format!("{} DCR", total.format_short()).into());
    ui.set_fiat_balance(total.format_usd_approx(snap.usd_cents_per_dcr).into());
    ui.set_spendable_balance(format!("{} DCR", snap.balances.spendable.format_short()).into());
    ui.set_spendable_short(snap.balances.spendable.format_short().into());
    ui.set_staked_balance(format!("{} DCR", snap.balances.staked.format_short()).into());
    ui.set_mixing_balance(format!("{} DCR", snap.balances.mixing_immature.format_short()).into());

    let total_f = (total.0.max(1)) as f32;
    ui.set_spendable_ratio((snap.balances.spendable.0.max(0) as f32 / total_f).clamp(0.02, 0.96));
    ui.set_staked_ratio((snap.balances.staked.0.max(0) as f32 / total_f).clamp(0.02, 0.96));

    // Sync & Tor rail pill
    let sync_prefix = match snap.network.sync_mode {
        SyncBackendMode::Spv => "SPV",
        SyncBackendMode::ManagedDcroxide => "dcroxide",
        SyncBackendMode::ExternalRpc => "RPC",
    };
    let tor_suffix = match snap.network.tor_mode {
        TorMode::Direct => "",
        TorMode::BuiltInArti => " · Arti",
        TorMode::ExternalSocks5 => " · SOCKS5",
    };
    ui.set_sync_status_label(
        format!(
            "{sync_prefix}{tor_suffix} · {}p · {}",
            snap.network.peer_count, snap.network.sync_stage
        )
        .into(),
    );

    // Privacy
    ui.set_auto_mix_enabled(snap.mix.enabled);
    ui.set_mix_paused(snap.mix.paused);
    ui.set_privacy_pct(i32::from(snap.balances.privacy_percent()));
    ui.set_mixed_balance(format!("{} DCR", snap.balances.mixed.format_short()).into());
    ui.set_unmixed_balance(format!("{} DCR", snap.balances.unmixed.format_short()).into());
    ui.set_epoch_label(format!("Epoch #{}", snap.mix.epoch_number).into());
    ui.set_mixpool_status(
        format!(
            "P2P Mixpool · {} peers · Next epoch: {}",
            snap.mix.active_peers, snap.mix.next_epoch_in
        )
        .into(),
    );

    // Staking
    let live_count = snap
        .tickets
        .iter()
        .filter(|t| t.status == TicketStatus::Live || t.status == TicketStatus::Immature)
        .count();
    ui.set_auto_staking_enabled(snap.staking.auto_staking_enabled);
    ui.set_liquid_reserve_input(snap.staking.liquid_reserve.format_short().into());
    ui.set_liquid_reserve_label(format!("{} DCR", snap.staking.liquid_reserve.format_short()).into());
    ui.set_vsp_badge_label(
        format!(
            "Auto-VSP ({}) · {} fee · {} uptime",
            snap.staking.active_vsp_host,
            snap.staking.active_vsp_fee,
            snap.staking.active_vsp_uptime
        )
        .into(),
    );
    ui.set_live_tickets(live_count as i32);
    ui.set_staked_locked_label(format!("{} DCR locked", snap.balances.staked.format_short()).into());
    ui.set_ticket_price_label(
        format!("{} DCR", snap.staking.current_ticket_price.format_short()).into(),
    );
    ui.set_next_window_label(format!("Next window: {}", snap.staking.next_window_in).into());
    ui.set_total_rewards_label(format!("+{} DCR", snap.staking.total_rewards.format_short()).into());
    ui.set_est_apy_label(format!("Est. {} APY", snap.staking.est_apy).into());
    ui.set_vsp_fee_summary(format!("{live_count} / {live_count} Paid").into());

    // Receive, Governance & Settings
    ui.set_receive_address(snap.receive_address.clone().into());
    ui.set_open_proposals(snap.proposals_needing_vote() as i32);
    ui.set_sync_mode(match snap.network.sync_mode {
        SyncBackendMode::Spv => 0,
        SyncBackendMode::ManagedDcroxide => 1,
        SyncBackendMode::ExternalRpc => 2,
    });
    ui.set_tor_mode(match snap.network.tor_mode {
        TorMode::Direct => 0,
        TorMode::BuiltInArti => 1,
        TorMode::ExternalSocks5 => 2,
    });
    ui.set_socks5_addr(snap.network.socks5_addr.clone().into());
    ui.set_strict_privacy(snap.network.strict_privacy);
    ui.set_last_backup_label(snap.last_backup_label.clone().into());

    // Transactions model
    let tx_rows: Vec<TxRow> = snap
        .transactions
        .iter()
        .map(|t| {
            let (kind_label, kind_code) = match t.kind {
                TxKind::Received => ("Received", 0),
                TxKind::Sent => ("Sent", 1),
                TxKind::TicketPurchase => ("Ticket Purchased", 2),
                TxKind::TicketVote => ("Ticket Vote", 3),
                TxKind::CoinJoinMix => ("StakeShuffle Mix", 4),
                TxKind::SelfTransfer => ("Internal Transfer", 5),
            };
            let amount_label = match t.kind {
                TxKind::CoinJoinMix => format!("CoinJoin · {} DCR", t.amount.format_short()),
                _ if t.amount.0 > 0 => format!("+{} DCR", t.amount.format_ledger()),
                _ => format!("{} DCR", t.amount.format_ledger()),
            };
            let status_label = if t.confirmations == 0 {
                "Pending (mempool)".to_string()
            } else {
                format!("Confirmed · {} confs", t.confirmations)
            };
            TxRow {
                txid: t.txid.clone().into(),
                short_txid: t.short_txid.clone().into(),
                kind_label: kind_label.into(),
                kind_code,
                amount_label: amount_label.into(),
                fee_label: format!("{} DCR", t.fee.format_ledger()).into(),
                timestamp: t.timestamp.clone().into(),
                account: t.account.clone().into(),
                status_label: status_label.into(),
                confirmed: t.confirmations > 0,
                block_label: t
                    .block_height
                    .map_or_else(|| "Unmined".to_string(), |h| format!("Block #{h}"))
                    .into(),
                counterparty: t.counterparty.clone().into(),
            }
        })
        .collect();
    ui.set_transactions(ModelRc::new(VecModel::from(tx_rows)));

    // Tickets model
    let ticket_rows: Vec<TicketRow> = snap
        .tickets
        .iter()
        .map(|tk| {
            let (status_label, status_code) = match tk.status {
                TicketStatus::Live => ("Live", 0),
                TicketStatus::Immature => ("Immature", 1),
                TicketStatus::Voted => ("Voted", 2),
                TicketStatus::Revoked => ("Revoked", 3),
            };
            TicketRow {
                short_hash: tk.short_hash.clone().into(),
                full_hash: tk.full_hash.clone().into(),
                status_label: status_label.into(),
                status_code,
                price_label: format!("{} DCR", tk.purchase_price.format_short()).into(),
                vsp_host: tk.vsp_host.clone().into(),
                fee_paid: tk.fee_paid,
                age: tk.age.clone().into(),
            }
        })
        .collect();
    ui.set_tickets(ModelRc::new(VecModel::from(ticket_rows)));

    // Governance Proposals model
    let prop_rows: Vec<ProposalRow> = snap
        .proposals
        .iter()
        .map(|p| {
            let (status_label, status_code) = match p.status {
                ProposalStatus::VotingActive => ("Voting Active", 0),
                ProposalStatus::Approved => ("Approved", 1),
                ProposalStatus::Rejected => ("Rejected", 2),
                ProposalStatus::PreVote => ("Pre-Vote", 3),
            };
            let yes_pct = (f32::from(p.yes_tenths) / 1000.0).clamp(0.0, 1.0);
            let no_tenths = 1000u16.saturating_sub(p.yes_tenths);
            let quorum_pct = (f32::from(p.quorum_tenths) / 1000.0).clamp(0.0, 1.0);
            let quorum_met = p.quorum_tenths >= p.quorum_required_tenths;
            ProposalRow {
                token: p.token.clone().into(),
                title: p.title.clone().into(),
                author: p.author.clone().into(),
                budget: p.budget.clone().into(),
                status_label: status_label.into(),
                status_code,
                time_label: p.time_label.clone().into(),
                summary: p.summary.clone().into(),
                yes_pct,
                yes_label: format!("{:.1}% Yes", f32::from(p.yes_tenths) / 10.0).into(),
                no_label: format!("{:.1}% No", f32::from(no_tenths) / 10.0).into(),
                quorum_pct,
                quorum_label: format!(
                    "{} · {:.1}% of {:.0}% required",
                    if quorum_met {
                        "Quorum Met"
                    } else {
                        "Pending Quorum"
                    },
                    f32::from(p.quorum_tenths) / 10.0,
                    f32::from(p.quorum_required_tenths) / 10.0
                )
                .into(),
                eligible_tickets: p.eligible_tickets as i32,
                user_vote: match p.user_vote {
                    VoteChoice::Abstain => 0,
                    VoteChoice::Yes => 1,
                    VoteChoice::No => 2,
                },
            }
        })
        .collect();
    ui.set_proposals(ModelRc::new(VecModel::from(prop_rows)));

    // Agendas model
    let agenda_rows: Vec<AgendaRow> = snap
        .agendas
        .iter()
        .map(|a| AgendaRow {
            id: a.id.clone().into(),
            title: a.title.clone().into(),
            description: a.description.clone().into(),
            status: a.status.clone().into(),
            choice: match a.choice {
                VoteChoice::Abstain => 0,
                VoteChoice::Yes => 1,
                VoteChoice::No => 2,
            },
        })
        .collect();
    ui.set_agendas(ModelRc::new(VecModel::from(agenda_rows)));

    // TSpends model
    let tspend_rows: Vec<TSpendRow> = snap
        .tspends
        .iter()
        .map(|ts| TSpendRow {
            hash: ts.hash.clone().into(),
            label: ts.label.clone().into(),
            amount_label: format!("{} DCR", ts.amount.format_short()).into(),
            expires_in: ts.expires_in.clone().into(),
            choice: match ts.choice {
                VoteChoice::Abstain => 0,
                VoteChoice::Yes => 1,
                VoteChoice::No => 2,
            },
        })
        .collect();
    ui.set_tspends(ModelRc::new(VecModel::from(tspend_rows)));

    // Accounts model
    let acct_rows: Vec<AccountRow> = snap
        .accounts
        .iter()
        .map(|a| {
            let (role_label, role_code) = match a.role {
                AccountRole::Mixed => ("Mixed · Private", 0),
                AccountRole::Unmixed => ("Unmixed · Queue", 1),
                AccountRole::Standard => ("Standard", 2),
            };
            AccountRow {
                index: a.index as i32,
                name: a.name.clone().into(),
                role_label: role_label.into(),
                role_code,
                total_label: format!("{} DCR", a.total.format_short()).into(),
                spendable_label: format!("{} DCR", a.spendable.format_short()).into(),
                xpub_preview: a.xpub_preview.clone().into(),
                hidden: a.hidden,
            }
        })
        .collect();
    ui.set_accounts(ModelRc::new(VecModel::from(acct_rows)));
}
