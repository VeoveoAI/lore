// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = lore::install_tls_profile() {
        eprintln!("Error: {err}");
        return ExitCode::FAILURE;
    }
    lore_chaos_client::chaos_main();
    ExitCode::SUCCESS
}
