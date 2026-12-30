use crate::database::pool::sanitize_db_url;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fmt;
use std::str::FromStr;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Development,
    Test,
    Production,
}

impl Environment {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Test => "test",
            Self::Production => "production",
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Environment {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "development" | "dev" => Ok(Self::Development),
            "test" => Ok(Self::Test),
            "production" | "prod" => Ok(Self::Production),
            other => Err(format!(
                "Invalid APP_ENVIRONMENT '{}'. Expected 'development', 'test', or 'production'.",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub environment: String,
    pub env_mode: Environment,
    pub host: String,
    pub port: u16,
    pub database: DatabaseConfig,
    pub cors: CorsConfig,
    pub jwt: JwtConfig,
    pub log_level: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    pub migration_url: Option<String>,
    pub max_connections: u32,
    pub min_connections: u32,
    pub timeout_seconds: u64,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &sanitize_db_url(&self.url))
            .field(
                "migration_url",
                &self.migration_url.as_deref().map(sanitize_db_url),
            )
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JwtConfig {
    pub secret: String,
    pub expiration_hours: i64,
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &"[REDACTED]")
            .field("expiration_hours", &self.expiration_hours)
            .finish()
    }
}

#[derive(Clone)]
pub struct SetupConfig {
    pub setup_database_url: String,
    pub timeout_seconds: u64,
}

impl fmt::Debug for SetupConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupConfig")
            .field(
                "setup_database_url",
                &sanitize_db_url(&self.setup_database_url),
            )
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

impl SetupConfig {
    /// Reads exclusively `SETUP_DATABASE_URL` from the current process environment.
    /// Never loads `.env` files and never falls back to `DATABASE_URL` or `MIGRATION_DATABASE_URL`.
    pub fn from_process_env() -> Result<Self, String> {
        Self::from_env_lookup(|k| env::var(k).ok())
    }

    /// Backwards-compatible alias that reads strictly from the current process environment
    /// without loading `.env` files.
    pub fn from_env() -> Result<Self, String> {
        Self::from_process_env()
    }

    pub fn from_env_lookup<F>(lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_setup_url = lookup("SETUP_DATABASE_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "SETUP_DATABASE_URL environment variable is required in process environment. Refusing to load .env or fall back to DATABASE_URL or MIGRATION_DATABASE_URL.".to_string()
            })?;

        let parsed = Url::parse(&raw_setup_url).map_err(|_| {
            "SETUP_DATABASE_URL is not a valid PostgreSQL connection URL.".to_string()
        })?;

        match parsed.scheme() {
            "postgres" | "postgresql" => {}
            other => {
                return Err(format!(
                    "SETUP_DATABASE_URL must use postgres/postgresql scheme, got '{}'.",
                    other
                ));
            }
        }

        let db_name = parsed.path().trim_start_matches('/');
        if db_name.is_empty() {
            return Err("SETUP_DATABASE_URL must specify a target database name.".to_string());
        }

        let username = parsed.username();
        if username.is_empty() {
            return Err(
                "SETUP_DATABASE_URL must specify the dedicated setup database role.".to_string(),
            );
        }
        if !matches!(username, "soc_setup" | "soc_setup_test") {
            return Err(format!(
                "SETUP_DATABASE_URL must use a dedicated setup role ('soc_setup' or 'soc_setup_test'), refusing '{}'.",
                username
            ));
        }

        if let Some(app_url) = lookup("DATABASE_URL") {
            if app_url.trim() == raw_setup_url {
                return Err("SETUP_DATABASE_URL must be distinct from DATABASE_URL.".to_string());
            }
        }
        if let Some(mig_url) = lookup("MIGRATION_DATABASE_URL") {
            if mig_url.trim() == raw_setup_url {
                return Err(
                    "SETUP_DATABASE_URL must be distinct from MIGRATION_DATABASE_URL.".to_string(),
                );
            }
        }

        let timeout_seconds = lookup("DATABASE_TIMEOUT_SECONDS")
            .unwrap_or_else(|| "10".to_string())
            .parse::<u64>()
            .map_err(|e| format!("Invalid DATABASE_TIMEOUT_SECONDS: {}", e))?;

        Ok(Self {
            setup_database_url: raw_setup_url,
            timeout_seconds,
        })
    }
}

fn validate_postgres_url(raw: &str, name: &str) -> Result<(), String> {
    let parsed = Url::parse(raw)
        .map_err(|_| format!("{} is not a valid PostgreSQL connection URL.", name))?;
    match parsed.scheme() {
        "postgres" | "postgresql" => {}
        other => {
            return Err(format!(
                "{} must use postgres or postgresql scheme, got '{}'.",
                name, other
            ));
        }
    }
    if parsed.path().trim_start_matches('/').is_empty() {
        return Err(format!("{} must specify a target database name.", name));
    }
    Ok(())
}

fn validate_production_jwt_secret(secret: &str) -> Result<(), String> {
    if secret.len() < 32 {
        return Err(
            "Production JWT_SECRET must be at least 32 bytes (256 bits) in length.".to_string(),
        );
    }

    let lower = secret.to_ascii_lowercase();
    if lower.contains("change_this")
        || lower.contains("super_secret")
        || lower.contains("dev_secret")
        || lower.contains("default")
        || lower.contains("example")
        || lower.contains("placeholder")
    {
        return Err(
            "Production JWT_SECRET appears to contain a weak/placeholder value.".to_string(),
        );
    }

    let unique_chars: HashSet<char> = secret.chars().collect();
    if unique_chars.len() < 10 {
        return Err("Production JWT_SECRET has insufficient character diversity.".to_string());
    }

    Ok(())
}

impl AppConfig {
    /// Loads `.env` (if present) then reads configuration from process environment variables.
    /// Intended for application/CLI binaries only; integration tests must never invoke this.
    pub fn from_env() -> Result<Self, String> {
        let _ = dotenvy::dotenv();
        Self::from_process_env()
    }

    /// Reads configuration strictly from process environment without touching `.env` files.
    pub fn from_process_env() -> Result<Self, String> {
        Self::from_env_lookup(|k| env::var(k).ok())
    }

    pub fn from_env_lookup<F>(lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_env = match lookup("APP_ENVIRONMENT") {
            Some(v) if !v.trim().is_empty() => v,
            _ => {
                if cfg!(debug_assertions) {
                    "development".to_string()
                } else {
                    return Err(
                        "APP_ENVIRONMENT must be explicitly set in release builds.".to_string()
                    );
                }
            }
        };

        let env_mode = Environment::from_str(&raw_env)?;
        let environment = env_mode.as_str().to_string();

        let host = lookup("SERVER_HOST")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let port = lookup("SERVER_PORT")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "8080".to_string())
            .parse::<u16>()
            .map_err(|e| format!("Invalid SERVER_PORT: {}", e))?;
        if port == 0 {
            return Err("SERVER_PORT must be a positive port number.".to_string());
        }

        let database_url = lookup("DATABASE_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "DATABASE_URL environment variable is required.".to_string())?;
        validate_postgres_url(&database_url, "DATABASE_URL")?;

        let migration_url = lookup("MIGRATION_DATABASE_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        if let Some(ref mig_url) = migration_url {
            validate_postgres_url(mig_url, "MIGRATION_DATABASE_URL")?;
        }

        let max_connections = lookup("DATABASE_MAX_CONNECTIONS")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "20".to_string())
            .parse::<u32>()
            .map_err(|e| format!("Invalid DATABASE_MAX_CONNECTIONS: {}", e))?;

        let min_connections = lookup("DATABASE_MIN_CONNECTIONS")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "5".to_string())
            .parse::<u32>()
            .map_err(|e| format!("Invalid DATABASE_MIN_CONNECTIONS: {}", e))?;

        if max_connections == 0 || min_connections > max_connections {
            return Err(
                "Invalid pool sizes: require 0 < max_connections and min_connections <= max_connections."
                    .to_string(),
            );
        }

        let timeout_seconds = lookup("DATABASE_TIMEOUT_SECONDS")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "10".to_string())
            .parse::<u64>()
            .map_err(|e| format!("Invalid DATABASE_TIMEOUT_SECONDS: {}", e))?;
        if timeout_seconds == 0 {
            return Err("DATABASE_TIMEOUT_SECONDS must be greater than 0.".to_string());
        }

        let raw_cors = lookup("CORS_ALLOWED_ORIGINS")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let allowed_origins: Vec<String> = match raw_cors {
            Some(raw) => raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            None => {
                if env_mode == Environment::Production {
                    return Err(
                        "CORS_ALLOWED_ORIGINS must be explicitly configured in production."
                            .to_string(),
                    );
                }
                vec![
                    "http://localhost:5173".to_string(),
                    "http://localhost:3000".to_string(),
                ]
            }
        };

        if env_mode == Environment::Production
            && (allowed_origins.is_empty() || allowed_origins.iter().any(|o| o == "*"))
        {
            return Err(
                "Production CORS_ALLOWED_ORIGINS must be non-empty and must not contain wildcard '*'."
                    .to_string(),
            );
        }

        let jwt_secret = lookup("JWT_SECRET")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "JWT_SECRET environment variable is required.".to_string())?;

        if env_mode == Environment::Production {
            validate_production_jwt_secret(&jwt_secret)?;
        } else if jwt_secret.len() < 16 {
            return Err("JWT_SECRET must be at least 16 characters.".to_string());
        }

        let jwt_expiration_hours = lookup("JWT_EXPIRATION_HOURS")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "24".to_string())
            .parse::<i64>()
            .map_err(|e| format!("Invalid JWT_EXPIRATION_HOURS: {}", e))?;
        if jwt_expiration_hours <= 0 || jwt_expiration_hours > 168 {
            return Err("JWT_EXPIRATION_HOURS must be between 1 and 168 hours.".to_string());
        }

        let log_level = lookup("RUST_LOG")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| {
                if env_mode == Environment::Production {
                    "info,soc_backend=info,tower_http=info".to_string()
                } else {
                    "info,soc_backend=debug".to_string()
                }
            });

        Ok(Self {
            environment,
            env_mode,
            host,
            port,
            database: DatabaseConfig {
                url: database_url,
                migration_url,
                max_connections,
                min_connections,
                timeout_seconds,
            },
            cors: CorsConfig { allowed_origins },
            jwt: JwtConfig {
                secret: jwt_secret,
                expiration_hours: jwt_expiration_hours,
            },
            log_level,
        })
    }
}
