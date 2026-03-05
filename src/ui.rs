//! ui.rs — egui desktop application.
//!
//! Tabs: Auth | Sign Doc | Verify Doc | Encrypt File | Decrypt File | About / Use Cases

use eframe::egui::{self, Color32, FontId, RichText, Stroke, Vec2};
use std::path::PathBuf;

use secureshare::ca::Ca;
use secureshare::user::{AuthenticatedUser, UserStore};
use secureshare::signing::{self, SignedDocument};
use secureshare::package;

// ── Colour palette ────────────────────────────────────────────────────────────
const BG:      Color32 = Color32::from_rgb(10,  13,  19);
const SURFACE: Color32 = Color32::from_rgb(16,  22,  32);
const CARD:    Color32 = Color32::from_rgb(22,  30,  44);
const BORDER:  Color32 = Color32::from_rgb(36,  50,  70);
const ACCENT:  Color32 = Color32::from_rgb(0,   210, 168);
const ACCENT2: Color32 = Color32::from_rgb(99,  179, 237);
const WARN:    Color32 = Color32::from_rgb(246, 173, 85);
const DANGER:  Color32 = Color32::from_rgb(252, 90,  90);
const SUCCESS: Color32 = Color32::from_rgb(72,  199, 142);
const TEXT:    Color32 = Color32::from_rgb(220, 230, 242);
const MUTED:   Color32 = Color32::from_rgb(100, 120, 148);
const MONO_BG: Color32 = Color32::from_rgb(7,   10,  16);

// ── Tab enum ──────────────────────────────────────────────────────────────────
#[derive(PartialEq, Clone, Copy)]
enum Tab { Auth, Sign, Verify, Encrypt, Decrypt, About }

// ── Per-tab state structs ─────────────────────────────────────────────────────
#[derive(PartialEq)]
enum AuthMode { Register, Login }

struct AuthState {
    mode:     AuthMode,
    username: String,
    password: String,
    status:   Option<(String, bool)>,
}
impl Default for AuthState {
    fn default() -> Self {
        Self { mode: AuthMode::Register,
               username: String::new(), password: String::new(), status: None }
    }
}

#[derive(Default)]
struct SignState {
    file_path:   Option<PathBuf>,
    file_bytes:  Option<Vec<u8>>,
    doc_name:    String,
    result_json: Option<String>,
    status:      Option<(String, bool)>,
    saved:       bool,
}

#[derive(Default)]
struct VerifyState {
    ssd_path: Option<PathBuf>,
    ssd_json: Option<String>,
    result:   Option<signing::VerifyResult>,
}

#[derive(Default)]
struct EncryptState {
    file_path:     Option<PathBuf>,
    file_bytes:    Option<Vec<u8>>,
    result:        Option<package::EncryptResult>,
    error:         Option<String>,
    working:       bool,
    show_keys:     bool,
    saved_bundle:  bool,
    saved_privkey: bool,
}

#[derive(Default)]
struct DecryptState {
    bundle_path:  Option<PathBuf>,
    bundle_json:  Option<String>,
    privkey_path: Option<PathBuf>,
    privkey_json: Option<String>,
    result:       Option<package::DecryptResult>,
    error:        Option<String>,
    working:      bool,
    saved:        bool,
}

// ── Root app ──────────────────────────────────────────────────────────────────
pub struct App {
    tab:     Tab,
    ca:      Ca,
    users:   UserStore,
    session: Option<AuthenticatedUser>,
    auth:    AuthState,
    sign:    SignState,
    verify:  VerifyState,
    enc:     EncryptState,
    dec:     DecryptState,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut v = egui::Visuals::dark();
        v.window_fill      = BG;
        v.panel_fill       = BG;
        v.faint_bg_color   = SURFACE;
        v.extreme_bg_color = MONO_BG;
        v.widgets.noninteractive.bg_fill   = CARD;
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.inactive.bg_fill         = CARD;
        v.widgets.inactive.fg_stroke       = Stroke::new(1.0, BORDER);
        v.widgets.hovered.bg_fill          = Color32::from_rgb(28, 40, 58);
        v.widgets.hovered.fg_stroke        = Stroke::new(1.5, ACCENT);
        v.widgets.active.bg_fill           = Color32::from_rgb(0, 55, 46);
        v.widgets.active.fg_stroke         = Stroke::new(2.0, ACCENT);
        v.selection.bg_fill                = Color32::from_rgba_premultiplied(0, 210, 168, 50);
        v.selection.stroke                 = Stroke::new(1.0, ACCENT);
        cc.egui_ctx.set_visuals(v);
        cc.egui_ctx.set_fonts(egui::FontDefinitions::default());

        Self {
            tab:     Tab::Auth,
            ca:      Ca::new().expect("CA init failed"),
            users:   UserStore::new(),
            session: None,
            auth:    AuthState::default(),
            sign:    SignState::default(),
            verify:  VerifyState::default(),
            enc:     EncryptState::default(),
            dec:     DecryptState::default(),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // ── Navigation bar ────────────────────────────────────────────────────
        egui::TopBottomPanel::top("nav")
            .frame(egui::Frame::none()
                .fill(SURFACE)
                .inner_margin(egui::Margin::symmetric(18.0, 0.0))
                .stroke(Stroke::new(1.0, BORDER)))
            .show(ctx, |ui| {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("⬡ SecureShare")
                        .color(ACCENT).font(FontId::proportional(17.0)).strong());
                    ui.add_space(14.0);
                    ui.separator();
                    ui.add_space(10.0);

                    // Session badge + logout
                    if let Some(u) = &self.session {
                        ui.label(RichText::new(format!("👤  {}", u.username))
                            .color(SUCCESS).small().strong());
                        ui.add_space(6.0);
                        if ui.add(egui::Button::new(
                            RichText::new("Logout").color(WARN).small()).frame(false)
                        ).clicked() {
                            self.session = None;
                            self.tab     = Tab::Auth;
                        }
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);
                    }

                    for (t, icon, label) in &[
                        (Tab::Auth,    "🔐", "Auth"),
                        (Tab::Sign,    "✍",  "Sign Doc"),
                        (Tab::Verify,  "🔍", "Verify Doc"),
                        (Tab::Encrypt, "🔒", "Encrypt File"),
                        (Tab::Decrypt, "🔓", "Decrypt File"),
                        (Tab::About,   "📖", "About & Use Cases"),
                    ] {
                        let active = self.tab == *t;
                        let txt = format!("{icon}  {label}");
                        let rt  = if active {
                            RichText::new(&txt).color(ACCENT).strong()
                        } else {
                            RichText::new(&txt).color(MUTED)
                        };
                        let btn = ui.add(egui::Button::new(rt).frame(false)
                            .min_size(Vec2::new(0.0, 34.0)));
                        if active {
                            let r = btn.rect;
                            ui.painter().line_segment(
                                [egui::pos2(r.min.x, r.max.y + 1.0),
                                 egui::pos2(r.max.x, r.max.y + 1.0)],
                                Stroke::new(2.0, ACCENT));
                        }
                        if btn.clicked() { self.tab = *t; }
                        ui.add_space(2.0);
                    }
                });
                ui.add_space(2.0);
            });

        // ── Right sidebar: registered users ───────────────────────────────────
        egui::SidePanel::right("users_panel")
            .resizable(false)
            .default_width(190.0)
            .frame(egui::Frame::none()
                .fill(SURFACE)
                .inner_margin(egui::Margin::same(12.0))
                .stroke(Stroke::new(1.0, BORDER)))
            .show(ctx, |ui| {
                ui.label(RichText::new("Registered Users").color(ACCENT).strong().small());
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);
                if self.users.users.is_empty() {
                    ui.label(RichText::new("None yet — register below").color(BORDER).small());
                }
                for u in &self.users.users {
                    ui.horizontal(|ui| {
                        let icon  = if u.revoked { "🚫" } else { "✅" };
                        let color = if u.revoked { DANGER } else { TEXT };
                        ui.label(RichText::new(icon).small());
                        ui.label(RichText::new(&u.username).color(color).small());
                    });
                }
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(RichText::new("CA Fingerprint").color(MUTED).small());
                ui.add_space(2.0);
                let fp = &secureshare::crypto::sha256_hex(self.ca.public_key_pem.as_bytes())[..20];
                ui.label(RichText::new(format!("{fp}…")).color(BORDER).monospace().small());
            });

        // ── Central panel ─────────────────────────────────────────────────────
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG)
                .inner_margin(egui::Margin::same(20.0)))
            .show(ctx, |ui| {
                match self.tab {
                    Tab::Auth    => draw_auth(ui, &mut self.auth, &mut self.users,
                                              &self.ca, &mut self.session),
                    Tab::Sign    => draw_sign(ui, &mut self.sign, &self.session),
                    Tab::Verify  => draw_verify(ui, &mut self.verify, &self.ca),
                    Tab::Encrypt => draw_encrypt(ui, &mut self.enc, &self.session),
                    Tab::Decrypt => draw_decrypt(ui, &mut self.dec),
                    Tab::About   => draw_about(ui),
                }
            });
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH PANEL
// ─────────────────────────────────────────────────────────────────────────────
fn draw_auth(
    ui:      &mut egui::Ui,
    s:       &mut AuthState,
    users:   &mut UserStore,
    ca:      &Ca,
    session: &mut Option<AuthenticatedUser>,
) {
    heading(ui, "🔐  User Authentication");
    ui.label(RichText::new(
        "Register to receive a CA-signed certificate binding your identity to your public key.\n\
         Login by proving possession of your password-protected private key."
    ).color(MUTED));
    ui.add_space(14.0);

    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        card(ui, |ui| {
            // Mode toggle
            ui.horizontal(|ui| {
                for (mode_val, label) in [
                    (&AuthMode::Register, "📝  Register"),
                    (&AuthMode::Login,    "🔑  Login"),
                ] {
                    let active = &s.mode == mode_val;
                    let color  = if active { ACCENT } else { MUTED };
                    if ui.add(egui::Button::new(
                        RichText::new(label).color(color).strong()).frame(false)
                    ).clicked() {
                        match mode_val {
                            &AuthMode::Register => s.mode = AuthMode::Register,
                            &AuthMode::Login    => s.mode = AuthMode::Login,
                        }
                        s.status = None;
                    }
                    ui.add_space(6.0);
                }
            });
            ui.add_space(12.0);

            section_label(ui, "Username");
            ui.add_space(4.0);
            ui.add(egui::TextEdit::singleline(&mut s.username)
                .hint_text("e.g. alice").desired_width(f32::INFINITY).text_color(TEXT));
            ui.add_space(10.0);

            section_label(ui, "Password");
            ui.add_space(4.0);
            ui.add(egui::TextEdit::singleline(&mut s.password)
                .hint_text("min 6 characters").password(true)
                .desired_width(f32::INFINITY).text_color(TEXT));
            ui.add_space(16.0);

            let (btn_label, btn_color) = match s.mode {
                AuthMode::Register => ("  📝  Register & Get Certificate  ", ACCENT),
                AuthMode::Login    => ("  🔑  Login  ", ACCENT2),
            };

            if ui.add(styled_btn(btn_label, btn_color)).clicked() {
                let uname = s.username.trim().to_string();
                let pwd   = s.password.clone();
                match s.mode {
                    AuthMode::Register => match users.register(&uname, &pwd, ca) {
                        Ok(u)  => {
                            s.status = Some((
                                format!("✅  Registered '{}' — CA certificate issued.", uname), true));
                            *session = Some(u);
                        }
                        Err(e) => s.status = Some((format!("❌  {e}"), false)),
                    },
                    AuthMode::Login => match users.authenticate(&uname, &pwd, ca) {
                        Ok(u)  => {
                            s.status = Some((
                                format!("✅  Logged in as '{uname}' — certificate validated."), true));
                            *session = Some(u);
                        }
                        Err(e) => s.status = Some((format!("❌  {e}"), false)),
                    },
                }
            }

            if let Some((msg, ok)) = &s.status {
                ui.add_space(10.0);
                ui.label(RichText::new(msg).color(if *ok { SUCCESS } else { DANGER }).small());
            }
        });

        let ui = &mut cols[1];
        if let Some(sess) = session {
            card(ui, |ui| {
                section_label(ui, "Active Session");
                ui.add_space(8.0);
                status_badge(ui, "AUTHENTICATED", SUCCESS);
                ui.add_space(10.0);
                kv(ui, "Username",    &sess.username);
                kv(ui, "Cert Serial", &trunc(&sess.certificate.serial, 34));
                kv(ui, "Issued",      &sess.certificate.issued_at[..10]);
                kv(ui, "Expires",     &sess.certificate.expires_at[..10]);
                kv(ui, "Pub Key",     &trunc(&sess.public_key_pem.lines()
                    .nth(1).unwrap_or(""), 38));
            });
        } else {
            card(ui, |ui| {
                ui.add_space(50.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("🔐").size(46.0).color(BORDER));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Not authenticated").color(MUTED));
                    ui.label(RichText::new("Register or login to continue").color(BORDER).small());
                });
                ui.add_space(50.0);
            });
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// SIGN DOCUMENT PANEL
// ─────────────────────────────────────────────────────────────────────────────
fn draw_sign(ui: &mut egui::Ui, s: &mut SignState, session: &Option<AuthenticatedUser>) {
    heading(ui, "✍  Sign Document");
    ui.label(RichText::new(
        "Sign any file with your RSA-2048 private key.  \
         The resulting .ssd envelope embeds your CA certificate so any recipient \
         can verify your identity without contacting the CA."
    ).color(MUTED));
    ui.add_space(14.0);

    if session.is_none() {
        card(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(16.0);
                ui.label(RichText::new("⚠  You must be logged in to sign documents").color(WARN));
                ui.add_space(16.0);
            });
        });
        return;
    }
    let user = session.as_ref().unwrap();

    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        card(ui, |ui| {
            section_label(ui, "① Select Document");
            ui.add_space(6.0);
            if let Some(p) = &s.file_path {
                file_badge(ui, &p.file_name().unwrap_or_default().to_string_lossy(),
                    &s.file_bytes.as_ref().map(|b| human_bytes(b.len())).unwrap_or_default(),
                    ACCENT);
                ui.add_space(6.0);
            }
            if ui.add(styled_btn("  📂  Choose File  ", ACCENT)).clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    if let Ok(bytes) = std::fs::read(&p) {
                        s.doc_name    = p.file_name().unwrap_or_default().to_string_lossy().to_string();
                        s.file_bytes  = Some(bytes);
                        s.file_path   = Some(p);
                        s.result_json = None;
                        s.status      = None;
                        s.saved       = false;
                    }
                }
            }
            ui.add_space(10.0);
            section_label(ui, "② Signing As");
            ui.add_space(4.0);
            ui.label(RichText::new(&user.username).color(SUCCESS).strong());
            ui.label(RichText::new(format!("Cert: {}", trunc(&user.certificate.serial, 26)))
                .color(MUTED).small());
            ui.add_space(14.0);
            ui.add_enabled_ui(s.file_bytes.is_some(), |ui| {
                if ui.add(styled_btn("  ✍  Sign Document  ", ACCENT)).clicked() {
                    if let Some(bytes) = &s.file_bytes {
                        match secureshare::signing::sign_document(bytes, &s.doc_name, user) {
                            Ok(doc) => match doc.to_json() {
                                Ok(json) => {
                                    s.result_json = Some(json);
                                    s.status = Some(("✅  Document signed successfully".into(), true));
                                }
                                Err(e) => s.status = Some((format!("❌  {e}"), false)),
                            },
                            Err(e) => s.status = Some((format!("❌  {e}"), false)),
                        }
                    }
                }
            });
            if let Some((msg, ok)) = &s.status {
                ui.add_space(8.0);
                ui.label(RichText::new(msg).color(if *ok { SUCCESS } else { DANGER }).small());
            }
        });

        let ui = &mut cols[1];
        if let Some(json) = &s.result_json {
            card(ui, |ui| {
                section_label(ui, "✅  Signed Document Ready");
                ui.add_space(6.0);
                ui.label(RichText::new(
                    "The .ssd file contains the document bytes, your CA certificate, \
                     and the RSA-PSS signature."
                ).color(MUTED).small());
                ui.add_space(8.0);
                mono_box(ui, &trunc(json, 500), 130.0);
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(styled_btn("💾  Save .ssd File", ACCENT2)).clicked() {
                        let stem = s.file_path.as_ref()
                            .and_then(|p| p.file_stem())
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "document".into());
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(&format!("{stem}_signed.ssd")).save_file()
                        {
                            if std::fs::write(&path, json).is_ok() { s.saved = true; }
                        }
                    }
                    if s.saved { ui.label(RichText::new("✓ Saved").color(SUCCESS).small()); }
                });
            });
        } else {
            empty_card(ui, "✍", "Select a file and sign it");
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// VERIFY DOCUMENT PANEL
// ─────────────────────────────────────────────────────────────────────────────
fn draw_verify(ui: &mut egui::Ui, s: &mut VerifyState, ca: &Ca) {
    heading(ui, "🔍  Verify Document");
    ui.label(RichText::new(
        "Load a .ssd file.  The system validates the embedded CA certificate, \
         checks document integrity via SHA-256, and verifies the RSA-PSS signature."
    ).color(MUTED));
    ui.add_space(14.0);

    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        card(ui, |ui| {
            section_label(ui, "Load .ssd File");
            ui.add_space(6.0);
            if let Some(p) = &s.ssd_path {
                file_badge(ui, &p.file_name().unwrap_or_default().to_string_lossy(), "", ACCENT2);
                ui.add_space(6.0);
            }
            if ui.add(styled_btn("  📄  Choose .ssd File  ", ACCENT2)).clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Signed Document", &["ssd"]).pick_file()
                {
                    match std::fs::read_to_string(&p) {
                        Ok(json) => { s.ssd_json = Some(json); s.ssd_path = Some(p); s.result = None; }
                        Err(e)   => eprintln!("Load error: {e}"),
                    }
                }
            }
            ui.add_space(14.0);
            ui.add_enabled_ui(s.ssd_json.is_some(), |ui| {
                if ui.add(styled_btn("  🔍  Verify Signature  ", ACCENT2)).clicked() {
                    if let Some(json) = &s.ssd_json {
                        match SignedDocument::from_json(json) {
                            Ok(doc) => s.result = Some(signing::verify_document(&doc, ca)),
                            Err(e)  => s.result = Some(signing::VerifyResult {
                                valid:         false,
                                signer:        String::new(),
                                document_name: String::new(),
                                document_hash: String::new(),
                                signed_at:     String::new(),
                                cert_subject:  String::new(),
                                cert_serial:   String::new(),
                                message:       format!("Parse error: {e}"),
                            }),
                        }
                    }
                }
            });
        });

        let ui = &mut cols[1];
        if let Some(r) = &s.result {
            card(ui, |ui| {
                if r.valid {
                    section_label(ui, "✅  Document is AUTHENTIC");
                    ui.add_space(6.0);
                    status_badge(ui, "ALL CHECKS PASSED", SUCCESS);
                } else {
                    section_label(ui, "❌  Verification FAILED");
                    ui.add_space(6.0);
                    status_badge(ui, "SIGNATURE INVALID", DANGER);
                }
                ui.add_space(10.0);
                kv(ui, "Signer",       &r.signer);
                kv(ui, "Document",     &r.document_name);
                kv(ui, "Signed At",    &r.signed_at[..19].replace('T', " "));
                kv(ui, "Cert Subject", &r.cert_subject);
                kv(ui, "Cert Serial",  &trunc(&r.cert_serial, 34));
                kv(ui, "Doc Hash",     &trunc(&r.document_hash, 42));
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);
                let col = if r.valid { SUCCESS } else { DANGER };
                ui.label(RichText::new(&r.message).color(col).small());
            });
        } else {
            empty_card(ui, "🔍", "Load a .ssd file and verify");
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// ENCRYPT FILE PANEL
// ─────────────────────────────────────────────────────────────────────────────
fn draw_encrypt(ui: &mut egui::Ui, s: &mut EncryptState, session: &Option<AuthenticatedUser>) {
    heading(ui, "🔒  Encrypt File");
    ui.label(RichText::new(
        "Hybrid encryption: AES-256-GCM encrypts the file, RSA-2048-OAEP wraps the AES key, \
         RSA-PSS signs the bundle.  A fresh key pair is generated for each file."
    ).color(MUTED));
    ui.add_space(14.0);

    let sender = session.as_ref().map(|u| u.username.as_str()).unwrap_or("anonymous");

    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        card(ui, |ui| {
            section_label(ui, "① Select File");
            ui.add_space(6.0);
            if let Some(p) = &s.file_path {
                let sz = s.file_bytes.as_ref().map(|b| human_bytes(b.len())).unwrap_or_default();
                file_badge(ui, &p.file_name().unwrap_or_default().to_string_lossy(), &sz, ACCENT);
                ui.add_space(6.0);
            }
            if ui.add(styled_btn("  📂  Choose File  ", ACCENT)).clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    match std::fs::read(&p) {
                        Ok(bytes) => {
                            s.file_bytes    = Some(bytes);
                            s.file_path     = Some(p);
                            s.result        = None;
                            s.error         = None;
                            s.saved_bundle  = false;
                            s.saved_privkey = false;
                        }
                        Err(e) => s.error = Some(e.to_string()),
                    }
                }
            }
            ui.add_space(8.0);
            ui.label(RichText::new(format!("Sending as:  {sender}")).color(MUTED).small());
            ui.add_space(14.0);
            let can = s.file_bytes.is_some() && !s.working;
            ui.add_enabled_ui(can, |ui| {
                if ui.add(styled_btn("  🔐  Encrypt  ", ACCENT)).clicked() {
                    s.working = true; s.error = None; s.result = None;
                }
            });
        });

        // Trigger encryption outside the borrow
        if s.working {
            if let Some(bytes) = &s.file_bytes {
                let name = s.file_path.as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".into());
                match package::encrypt_file(bytes, &name, sender) {
                    Ok(r)  => { s.result = Some(r); s.error = None; }
                    Err(e) => s.error = Some(e.to_string()),
                }
            }
            s.working = false;
        }

        let ui = &mut cols[1];
        if let Some(err) = &s.error { card(ui, |ui| error_box(ui, err)); }
        if let Some(r) = &s.result {
            card(ui, |ui| {
                section_label(ui, "✅  Encrypted");
                ui.add_space(8.0);
                kv(ui, "Bundle ID",   &trunc(&r.bundle_id, 34));
                kv(ui, "File Hash",   &trunc(&r.file_hash, 42));
                kv(ui, "Cipher Hash", &trunc(&r.cipher_hash, 42));
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(10.0);
                section_label(ui, "Save Output Files");
                ui.add_space(6.0);
                ui.label(RichText::new(
                    "Send .ssx to recipient via any channel.  \
                     Send .privkey via a separate secure channel."
                ).color(MUTED).small());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(styled_btn("💾 Save .ssx", ACCENT2)).clicked() {
                        let stem = s.file_path.as_ref().and_then(|p| p.file_stem())
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "file".into());
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(&format!("{stem}.ssx")).save_file()
                        {
                            if std::fs::write(&path, &r.bundle_json).is_ok() {
                                s.saved_bundle = true;
                            }
                        }
                    }
                    if s.saved_bundle { ui.label(RichText::new("✓").color(SUCCESS)); }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.add(styled_btn("🔑 Save .privkey", WARN)).clicked() {
                        let stem = s.file_path.as_ref().and_then(|p| p.file_stem())
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "file".into());
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(&format!("{stem}.privkey")).save_file()
                        {
                            if std::fs::write(&path, &r.privkey_json).is_ok() {
                                s.saved_privkey = true;
                            }
                        }
                    }
                    if s.saved_privkey { ui.label(RichText::new("✓").color(SUCCESS)); }
                });
                ui.add_space(8.0);
                let lbl = if s.show_keys { "▲ Hide Keys" } else { "▼ Show Raw Keys" };
                if ui.add(egui::Button::new(RichText::new(lbl).color(MUTED)).frame(false))
                    .clicked() { s.show_keys = !s.show_keys; }
                if s.show_keys { mono_box(ui, &r.priv_key_pem, 90.0); }
            });
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// DECRYPT FILE PANEL
// ─────────────────────────────────────────────────────────────────────────────
fn draw_decrypt(ui: &mut egui::Ui, s: &mut DecryptState) {
    heading(ui, "🔓  Decrypt File");
    ui.label(RichText::new(
        "Load the .ssx bundle and matching .privkey file.  \
         The RSA-PSS signature is verified before any decryption occurs."
    ).color(MUTED));
    ui.add_space(14.0);

    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        card(ui, |ui| {
            section_label(ui, "① Load .ssx Bundle");
            ui.add_space(6.0);
            if let Some(p) = &s.bundle_path {
                file_badge(ui, &p.file_name().unwrap_or_default().to_string_lossy(), "", ACCENT2);
                ui.add_space(4.0);
            }
            if ui.add(styled_btn("  📦  Choose .ssx  ", ACCENT2)).clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Bundle", &["ssx"]).pick_file()
                {
                    match std::fs::read_to_string(&p) {
                        Ok(j) => { s.bundle_json = Some(j); s.bundle_path = Some(p);
                                   s.result = None; s.error = None; }
                        Err(e) => s.error = Some(e.to_string()),
                    }
                }
            }
            ui.add_space(10.0);
            section_label(ui, "② Load .privkey File");
            ui.add_space(6.0);
            if let Some(p) = &s.privkey_path {
                file_badge(ui, &p.file_name().unwrap_or_default().to_string_lossy(), "", WARN);
                ui.add_space(4.0);
            }
            if ui.add(styled_btn("  🔑  Choose .privkey  ", WARN)).clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Private Key", &["privkey"]).pick_file()
                {
                    match std::fs::read_to_string(&p) {
                        Ok(j) => { s.privkey_json = Some(j); s.privkey_path = Some(p);
                                   s.result = None; s.error = None; }
                        Err(e) => s.error = Some(e.to_string()),
                    }
                }
            }
            ui.add_space(14.0);
            let can = s.bundle_json.is_some() && s.privkey_json.is_some() && !s.working;
            ui.add_enabled_ui(can, |ui| {
                if ui.add(styled_btn("  🔓  Decrypt  ", SUCCESS)).clicked() {
                    s.working = true; s.error = None; s.result = None;
                }
            });
        });

        if s.working {
            if let (Some(bj), Some(pj)) = (&s.bundle_json, &s.privkey_json) {
                match package::decrypt_file(bj, pj) {
                    Ok(r)  => { s.result = Some(r); s.error = None; }
                    Err(e) => s.error = Some(e.to_string()),
                }
            }
            s.working = false;
        }

        let ui = &mut cols[1];
        if let Some(err) = &s.error { card(ui, |ui| error_box(ui, err)); }
        if let Some(r) = &s.result {
            card(ui, |ui| {
                section_label(ui, "✅  Decrypted Successfully");
                ui.add_space(8.0);
                status_badge(ui, "SIGNATURE VALID", SUCCESS);
                ui.add_space(10.0);
                kv(ui, "File",      &r.original_name);
                kv(ui, "Sender",    &r.sender_label);
                kv(ui, "Encrypted", &r.encrypted_at[..19].replace('T', " "));
                kv(ui, "Size",      &human_bytes(r.plaintext.len()));
                kv(ui, "Hash",      &trunc(&r.file_hash, 42));
                ui.add_space(12.0);
                if ui.add(styled_btn("💾  Save Decrypted File", SUCCESS)).clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name(&r.original_name).save_file()
                    {
                        if std::fs::write(&path, &r.plaintext).is_ok() { s.saved = true; }
                    }
                }
                if s.saved {
                    ui.add_space(4.0);
                    ui.label(RichText::new("✓ File saved").color(SUCCESS).small());
                }
            });
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// ABOUT & USE CASES PANEL
// ─────────────────────────────────────────────────────────────────────────────
fn draw_about(ui: &mut egui::Ui) {
    heading(ui, "📖  About SecureShare & Real-World Use Cases");
    ui.add_space(4.0);

    egui::ScrollArea::vertical().show(ui, |ui| {

        // ── How it works ──────────────────────────────────────────────────────
        card(ui, |ui| {
            section_label(ui, "Architecture Overview");
            ui.add_space(8.0);
            for line in [
                "• A root Certificate Authority (CA) is initialised on startup with a fresh RSA-2048 key pair",
                "• Each user registers → key pair generated → CA issues a certificate → private key stored in PBKDF2+AES keystore",
                "• Authentication = password decrypts keystore + CA validates certificate",
                "• Certificate revocation = per-account flag checked before every login",
                "• Document signing = RSA-PSS over (id|signer|name|hash|timestamp) + SHA-256(content)",
                "• File encryption = AES-256-GCM + RSA-OAEP key wrapping + RSA-PSS signature — one fresh key pair per file",
            ] {
                ui.label(RichText::new(line).color(TEXT).small());
                ui.add_space(2.0);
            }
        });
        ui.add_space(10.0);

        // ── Algorithms table ──────────────────────────────────────────────────
        card(ui, |ui| {
            section_label(ui, "Algorithms & Their Roles");
            ui.add_space(8.0);
            for (alg, role) in [
                ("AES-256-GCM",          "Authenticated symmetric file/message encryption"),
                ("RSA-2048 OAEP",        "Asymmetric key wrapping — AES key protected by RSA"),
                ("RSA-2048 PSS",         "Digital signatures (SHA-256 hash, blinded signing key)"),
                ("PBKDF2-HMAC-SHA-256",  "Password → AES key (100 000 iterations, random salt)"),
                ("SHA-256",              "Document hashing, payload construction, fingerprints"),
            ] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(alg).color(ACCENT).monospace().small().strong());
                    ui.label(RichText::new(" — ").color(MUTED).small());
                    ui.label(RichText::new(role).color(TEXT).small());
                });
                ui.add_space(2.0);
            }
        });
        ui.add_space(10.0);

        // ── Use Case 1 ────────────────────────────────────────────────────────
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("USE CASE 1").color(ACCENT2).strong().small());
                ui.add_space(6.0);
                section_label(ui, "Legal Document Signing & Notarisation");
            });
            ui.add_space(6.0);
            ui.label(RichText::new(
                "🔴 Security Problem:"
            ).color(DANGER).strong().small());
            ui.label(RichText::new(
                "Law firms and courts need to prove that a contract (a) was signed by a specific \
                 authorised person, (b) has not been altered since signing, and (c) the signatory's \
                 identity was verified.  Email-based PDF signing provides no cryptographic guarantee."
            ).color(TEXT).small());
            ui.add_space(6.0);
            ui.label(RichText::new(
                "✅ How SecureShare Solves It:"
            ).color(SUCCESS).strong().small());
            for bullet in [
                "• Each lawyer registers and receives a CA-signed certificate binding their legal name to their public key",
                "• Signing a contract produces an .ssd file whose signature covers the document hash, signer identity, and timestamp",
                "• Any alteration to the document (even a single byte) changes the SHA-256 hash, invalidating the signature",
                "• The embedded CA certificate proves the signer's identity was verified at registration — no separate trust service needed",
                "• Revocation prevents a dismissed partner from signing documents after leaving the firm",
            ] {
                ui.label(RichText::new(bullet).color(TEXT).small());
            }
        });
        ui.add_space(10.0);

        // ── Use Case 2 ────────────────────────────────────────────────────────
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("USE CASE 2").color(ACCENT2).strong().small());
                ui.add_space(6.0);
                section_label(ui, "Healthcare Patient Record Distribution");
            });
            ui.add_space(6.0);
            ui.label(RichText::new(
                "🔴 Security Problems:"
            ).color(DANGER).strong().small());
            ui.label(RichText::new(
                "Hospitals share patient records between departments and external specialists over \
                 hospital networks that may be monitored.  Requirements: confidentiality (only the \
                 intended recipient can read the record), integrity (the record must not be altered \
                 in transit), and authentication (the recipient must know who sent the record)."
            ).color(TEXT).small());
            ui.add_space(6.0);
            ui.label(RichText::new(
                "✅ How SecureShare Solves It:"
            ).color(SUCCESS).strong().small());
            for bullet in [
                "• AES-256-GCM encrypts the patient record — the storage provider (cloud, email server) sees only ciphertext",
                "• The AES key is RSA-OAEP wrapped for the recipient's public key — only the holder of the matching private key can decrypt",
                "• GCM authentication tag and RSA-PSS signature independently detect any byte-level tampering in transit",
                "• The sender's RSA-PSS signature on the bundle proves which doctor sent the record",
                "• PBKDF2-protected keystores mean a stolen laptop does not expose patient data without the doctor's password",
                "• Per-file key isolation: compromise of one record's key does not expose any other patient's records",
            ] {
                ui.label(RichText::new(bullet).color(TEXT).small());
            }
        });
        ui.add_space(10.0);

        // ── Use Case 3 ────────────────────────────────────────────────────────
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("USE CASE 3").color(ACCENT2).strong().small());
                ui.add_space(6.0);
                section_label(ui, "Secure Corporate IP & Financial Report Sharing");
            });
            ui.add_space(6.0);
            ui.label(RichText::new(
                "🔴 Security Problems:"
            ).color(DANGER).strong().small());
            ui.label(RichText::new(
                "Remote teams need to share sensitive internal files (financial reports, source code, \
                 M&A documents) via cloud storage or email without exposing contents to the storage \
                 provider, a network eavesdropper, or an insider who intercepts the file in transit."
            ).color(TEXT).small());
            ui.add_space(6.0);
            ui.label(RichText::new(
                "✅ How SecureShare Solves It:"
            ).color(SUCCESS).strong().small());
            for bullet in [
                "• The .ssx bundle can be uploaded to any cloud storage or sent via email — it is AES-256-GCM ciphertext",
                "• Even if the cloud provider is compromised, the file content remains unreadable without the .privkey",
                "• Two-channel distribution (.ssx over cloud, .privkey via secure out-of-band) mirrors PGP best practices",
                "• The RSA-PSS signature in every bundle detects tampering — a malicious storage provider cannot silently alter files",
                "• Per-file RSA key pairs limit blast radius: if one file's key is compromised, all other files remain secure",
                "• The CA certificate on every user ensures only authorised employees can be senders of authenticated files",
            ] {
                ui.label(RichText::new(bullet).color(TEXT).small());
            }
        });
        ui.add_space(10.0);

        // ── Security properties table ─────────────────────────────────────────
        card(ui, |ui| {
            section_label(ui, "Security Properties Summary");
            ui.add_space(8.0);
            for (prop, mechanism) in [
                ("Confidentiality",    "AES-256-GCM — encrypted by design, no plaintext ever stored in .ssx"),
                ("Integrity",          "GCM auth tag + RSA-PSS signature — any modification is detected before decryption"),
                ("Authenticity",       "CA-signed certificates + RSA-PSS signatures bind every action to a verified identity"),
                ("Non-repudiation",    "RSA-PSS signatures cannot be forged without the signer's private key"),
                ("MITM defence",       "CA certificate validation — forged public keys are rejected at verify time"),
                ("Replay resistance",  "Unique UUID + timestamp in every signed document payload"),
                ("Key isolation",      "Per-file RSA key pairs — one compromise does not cascade"),
                ("Secure key storage", "PBKDF2-HMAC-SHA-256 (100 000 iter) + AES-256-GCM keystore"),
                ("Revocation",         "Per-account flag checked at every authentication attempt"),
            ] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{prop}:")).color(ACCENT).small().strong()
                        .monospace());
                    ui.label(RichText::new(mechanism).color(TEXT).small());
                });
                ui.add_space(2.0);
            }
        });
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared UI helpers
// ─────────────────────────────────────────────────────────────────────────────

fn heading(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).color(TEXT).font(FontId::proportional(21.0)).strong());
    ui.add_space(4.0);
}

fn section_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).color(ACCENT).strong().font(FontId::proportional(13.0)));
}

fn card(ui: &mut egui::Ui, f: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(CARD)
        .rounding(egui::Rounding::same(10.0))
        .stroke(Stroke::new(1.0, BORDER))
        .inner_margin(egui::Margin::same(16.0))
        .show(ui, f);
    ui.add_space(2.0);
}

fn empty_card(ui: &mut egui::Ui, icon: &str, msg: &str) {
    card(ui, |ui| {
        ui.add_space(44.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(icon).size(44.0).color(BORDER));
            ui.add_space(8.0);
            ui.label(RichText::new(msg).color(MUTED));
        });
        ui.add_space(44.0);
    });
}

fn kv(ui: &mut egui::Ui, key: &str, val: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{key}:")).color(MUTED).small().monospace());
        ui.label(RichText::new(val).color(TEXT).small().monospace());
    });
    ui.add_space(2.0);
}

fn file_badge(ui: &mut egui::Ui, name: &str, size: &str, color: Color32) {
    egui::Frame::none()
        .fill(Color32::from_rgba_premultiplied(color.r(), color.g(), color.b(), 18))
        .rounding(egui::Rounding::same(6.0))
        .stroke(Stroke::new(1.0, color))
        .inner_margin(egui::Margin::symmetric(10.0, 5.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📄").small());
                ui.label(RichText::new(name).color(color).small().strong());
                if !size.is_empty() {
                    ui.label(RichText::new(format!("({size})")).color(MUTED).small());
                }
            });
        });
}

fn status_badge(ui: &mut egui::Ui, label: &str, color: Color32) {
    egui::Frame::none()
        .fill(Color32::from_rgba_premultiplied(color.r(), color.g(), color.b(), 28))
        .rounding(egui::Rounding::same(6.0))
        .stroke(Stroke::new(1.5, color))
        .inner_margin(egui::Margin::symmetric(12.0, 6.0))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(color).strong().small());
        });
}

fn error_box(ui: &mut egui::Ui, msg: &str) {
    egui::Frame::none()
        .fill(Color32::from_rgba_premultiplied(252, 90, 90, 18))
        .rounding(egui::Rounding::same(8.0))
        .stroke(Stroke::new(1.0, DANGER))
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, |ui| {
            ui.label(RichText::new("❌  Error").color(DANGER).strong().small());
            ui.add_space(4.0);
            ui.label(RichText::new(msg).color(TEXT).small());
        });
}

fn mono_box(ui: &mut egui::Ui, text: &str, max_h: f32) {
    egui::Frame::none()
        .fill(MONO_BG)
        .rounding(egui::Rounding::same(6.0))
        .stroke(Stroke::new(1.0, BORDER))
        .inner_margin(egui::Margin::same(8.0))
        .show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(max_h).show(ui, |ui| {
                ui.add(egui::Label::new(
                    RichText::new(text).small().monospace().color(MUTED)));
            });
        });
}

fn styled_btn(label: &str, color: Color32) -> impl egui::Widget {
    egui::Button::new(RichText::new(label).color(color).strong())
        .fill(Color32::from_rgba_premultiplied(color.r(), color.g(), color.b(), 20))
        .stroke(Stroke::new(1.0, color))
        .rounding(egui::Rounding::same(7.0))
        .min_size(Vec2::new(0.0, 32.0))
}

fn human_bytes(n: usize) -> String {
    if n < 1024 { format!("{n} B") }
    else if n < 1_048_576 { format!("{:.1} KB", n as f64 / 1024.0) }
    else { format!("{:.2} MB", n as f64 / 1_048_576.0) }
}

fn trunc(s: &str, max: usize) -> String {
    if s.len() <= max { s.to_string() } else { format!("{}…", &s[..max]) }
}
