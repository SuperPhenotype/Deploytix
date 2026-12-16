//! User configuration panel

use crate::gui::{
    state::{RootMode, UserState},
    theme, widgets,
};
use egui::Ui;

/// Render user configuration sections. Returns `true` when valid.
pub(crate) fn show_sections(ui: &mut Ui, user: &mut UserState) -> bool {
    widgets::section(ui, "Account", |ui| {
        ui.horizontal(|ui| {
            ui.label("Username:");
            ui.text_edit_singleline(&mut user.username);
        });
        ui.add_space(theme::SPACING_XS);

        ui.horizontal(|ui| {
            ui.label("Password:");
            ui.add(egui::TextEdit::singleline(&mut user.password).password(true));
        });
        ui.add_space(theme::SPACING_XS);

        ui.horizontal(|ui| {
            ui.label("Confirm:");
            ui.add(egui::TextEdit::singleline(&mut user.password_confirm).password(true));
        });
        ui.add_space(theme::SPACING_SM);

        ui.checkbox(
            &mut user.sudoer,
            "Administrator (wheel and adm groups, sudo access)",
        );
        if user.sudoer {
            ui.indent("sudo_nopasswd", |ui| {
                ui.checkbox(
                    &mut user.sudo_nopasswd,
                    "Run sudo without asking for the password (not recommended)",
                );
            });
        }
    });

    widgets::section(ui, "Root account", |ui| {
        ui.radio_value(
            &mut user.root_mode,
            RootMode::OwnPassword,
            "Its own password",
        );
        ui.radio_value(
            &mut user.root_mode,
            RootMode::SameAsUser,
            "The same password as the user",
        );
        ui.radio_value(
            &mut user.root_mode,
            RootMode::Locked,
            "Locked (administer through sudo only)",
        );
        if user.root_mode == RootMode::OwnPassword {
            ui.add_space(theme::SPACING_XS);
            ui.horizontal(|ui| {
                ui.label("Root password:");
                ui.add(egui::TextEdit::singleline(&mut user.root_password).password(true));
            });
            ui.add_space(theme::SPACING_XS);
            ui.horizontal(|ui| {
                ui.label("Confirm:");
                ui.add(egui::TextEdit::singleline(&mut user.root_password_confirm).password(true));
            });
        }
    });

    // Validation
    if user.username.is_empty() {
        widgets::validation_error(ui, "Username cannot be empty");
        return false;
    }
    if user.username.contains(' ') {
        widgets::validation_error(ui, "Username cannot contain spaces");
        return false;
    }
    if user.password.is_empty() {
        widgets::validation_error(ui, "Password cannot be empty");
        return false;
    }
    if user.password != user.password_confirm {
        widgets::validation_error(ui, "Passwords do not match");
        return false;
    }
    match user.root_mode {
        RootMode::OwnPassword if user.root_password.is_empty() => {
            widgets::validation_error(ui, "Root password cannot be empty");
            return false;
        }
        RootMode::OwnPassword if user.root_password != user.root_password_confirm => {
            widgets::validation_error(ui, "Root passwords do not match");
            return false;
        }
        RootMode::Locked if !user.sudoer => {
            widgets::validation_error(
                ui,
                "With root locked the user must be an administrator, or nobody could manage the system",
            );
            return false;
        }
        _ => {}
    }

    true
}
