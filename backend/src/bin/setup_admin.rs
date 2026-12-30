use soc_backend::config::{DatabaseConfig, SetupConfig};
use soc_backend::database::pool::create_pool;
use soc_backend::models::SetupAdminInput;
use soc_backend::repositories::UserRepository;
use sqlx::Row;
use std::io::{self, BufRead, IsTerminal, Write};
use validator::Validate;

#[cfg(windows)]
mod console_echo {
    use std::io;

    const STD_INPUT_HANDLE: u32 = 0xFFFFFFF6; // -10 as u32
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> isize;
        fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> i32;
    }

    pub struct EchoGuard {
        handle: isize,
        original_mode: u32,
    }

    impl EchoGuard {
        pub fn disable() -> io::Result<Self> {
            unsafe {
                let handle = GetStdHandle(STD_INPUT_HANDLE);
                if handle == 0 || handle == -1 {
                    return Err(io::Error::other(
                        "Unable to acquire standard input console handle",
                    ));
                }
                let mut mode: u32 = 0;
                if GetConsoleMode(handle, &mut mode) == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Standard input is not an interactive Windows console; refusing echoed password entry.",
                    ));
                }
                if SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0 {
                    return Err(io::Error::other("Failed to disable console input echo."));
                }
                Ok(Self {
                    handle,
                    original_mode: mode,
                })
            }
        }
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetConsoleMode(self.handle, self.original_mode);
            }
        }
    }
}

#[cfg(unix)]
mod console_echo {
    use std::io;
    use std::process::Command;

    pub struct EchoGuard;

    impl EchoGuard {
        pub fn disable() -> io::Result<Self> {
            let status = Command::new("stty").arg("-echo").status()?;
            if !status.success() {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "Failed to disable terminal echo via stty.",
                ));
            }
            Ok(Self)
        }
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            let _ = Command::new("stty").arg("echo").status();
        }
    }
}

fn prompt_line(label: &str) -> Result<String, String> {
    print!("{}", label);
    io::stdout()
        .flush()
        .map_err(|e| format!("Failed to flush stdout: {}", e))?;

    let stdin = io::stdin();
    let mut line = String::new();
    let bytes = stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read input: {}", e))?;
    if bytes == 0 {
        return Err("Unexpected end of input while prompting.".to_string());
    }
    Ok(line.trim().to_string())
}

fn prompt_password_no_echo(label: &str) -> Result<String, String> {
    if !io::stdin().is_terminal() {
        return Err(
            "Password entry requires an interactive terminal so input echo can be disabled."
                .to_string(),
        );
    }

    print!("{}", label);
    io::stdout()
        .flush()
        .map_err(|e| format!("Failed to flush stdout: {}", e))?;

    let _guard = console_echo::EchoGuard::disable()
        .map_err(|e| format!("Cannot disable terminal echo safely: {}", e))?;

    let mut line = String::new();
    let read_res = io::stdin().lock().read_line(&mut line);
    drop(_guard);
    println!();

    let bytes = read_res.map_err(|e| format!("Failed to read password input: {}", e))?;
    if bytes == 0 {
        return Err("Unexpected end of input while reading password.".to_string());
    }

    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[tokio::main]
async fn main() {
    if std::env::args_os().nth(1).is_some() {
        eprintln!(
            "ERROR: This setup utility does not accept command-line arguments. Passphrases and credentials must never be passed on the command line."
        );
        std::process::exit(1);
    }

    let setup_cfg = match SetupConfig::from_process_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("ERROR: {}", err);
            std::process::exit(1);
        }
    };

    let db_cfg = DatabaseConfig {
        url: setup_cfg.setup_database_url.clone(),
        migration_url: None,
        max_connections: 2,
        min_connections: 1,
        timeout_seconds: setup_cfg.timeout_seconds,
    };

    let pool = match create_pool(&db_cfg).await {
        Ok(p) => p,
        Err(_) => {
            eprintln!("ERROR: Failed to connect to PostgreSQL using SETUP_DATABASE_URL.");
            std::process::exit(1);
        }
    };

    let exit_code = match run_interactive_setup(&pool).await {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("ERROR: {}", msg);
            1
        }
    };

    pool.close().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

async fn run_interactive_setup(pool: &sqlx::PgPool) -> Result<(), String> {
    // 1. Verify actual connected database and setup role posture
    let identity_row =
        sqlx::query("SELECT current_database() AS db_name, current_user AS role_name")
            .fetch_one(pool)
            .await
            .map_err(|e| format!("Failed to verify PostgreSQL session identity: {}", e))?;

    let db_name: String = identity_row.get("db_name");
    let role_name: String = identity_row.get("role_name");

    if !matches!(role_name.as_str(), "soc_setup" | "soc_setup_test") {
        return Err(format!(
            "Setup CLI must authenticate as a dedicated setup role ('soc_setup' or 'soc_setup_test'), connected as '{}'.",
            role_name
        ));
    }

    let role_flags = sqlx::query(
        r#"
        SELECT r.rolsuper, r.rolinherit, r.rolcreatedb, r.rolcreaterole, r.rolbypassrls, r.rolreplication,
               (SELECT COUNT(*) FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid) AS membership_count
        FROM pg_catalog.pg_roles r
        WHERE r.rolname = current_user
        "#,
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("Failed to inspect setup role attributes: {}", e))?;

    let rolsuper: bool = role_flags.get("rolsuper");
    let rolinherit: bool = role_flags.get("rolinherit");
    let rolcreatedb: bool = role_flags.get("rolcreatedb");
    let rolcreaterole: bool = role_flags.get("rolcreaterole");
    let rolbypassrls: bool = role_flags.get("rolbypassrls");
    let rolreplication: bool = role_flags.get("rolreplication");
    let membership_count: i64 = role_flags.get("membership_count");

    if rolsuper
        || rolinherit
        || rolcreatedb
        || rolcreaterole
        || rolbypassrls
        || rolreplication
        || membership_count > 0
    {
        return Err(format!(
            "Refusing setup: role '{}' violates least-privilege requirements (must be NOSUPERUSER, NOINHERIT, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS, NOREPLICATION, zero role memberships).",
            role_name
        ));
    }

    println!(
        "Verified isolated setup connection: database='{}', role='{}'.",
        db_name, role_name
    );

    // 2. Verify initialization is actually pending
    let setup_required = UserRepository::is_setup_required(pool)
        .await
        .map_err(|e| format!("Setup state verification failed: {}", e))?;

    if !setup_required {
        return Err(
            "Initial administrator setup has already been completed. Further accounts must be provisioned by an authenticated administrator."
                .to_string(),
        );
    }

    // 3. Collect operator details interactively (passwords read with echo disabled)
    println!("\n=== SOC Ops Sentinel — One-Time Initial Administrator Setup ===");
    let username = prompt_line("Administrator Username (3-32 chars): ")?;
    let email = prompt_line("Official Email Address: ")?;
    let full_name = prompt_line("Full Name / Callsign (2-64 chars): ")?;
    let password = prompt_password_no_echo("Master Passphrase (12-128 bytes, hidden): ")?;
    let confirm_password = prompt_password_no_echo("Confirm Master Passphrase (hidden): ")?;

    let input = SetupAdminInput {
        username,
        email,
        password,
        confirm_password,
        full_name,
    };

    input
        .validate()
        .map_err(|e| format!("Validation error: {}", e))?;

    // 4. Execute policy, history check, Argon2id hash, and atomic DB setup
    let (user, roles) = UserRepository::setup_initial_admin(pool, &input)
        .await
        .map_err(|e| format!("Setup failed: {}", e))?;

    println!("\nSUCCESS: Initial administrator configured and system_initialization sealed.");
    println!("  User ID  : {}", user.id);
    println!("  Username : {}", user.username);
    println!("  Email    : {}", user.email);
    println!("  Roles    : {}", roles.join(", "));
    println!("You may now sign in through the SOC web console with these credentials.");

    Ok(())
}
