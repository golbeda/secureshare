#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod ui;
use secureshare as _;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SecureShare — PKI Authentication & Secure Document System")
            .with_inner_size([1160.0, 760.0])
            .with_min_inner_size([900.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native("SecureShare", options,
        Box::new(|cc| Box::new(ui::App::new(cc))))
}
