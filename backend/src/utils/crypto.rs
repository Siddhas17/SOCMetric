use crate::errors::AppError;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use std::sync::OnceLock;

fn bootstrap_0002_hash() -> &'static str {
    static HASH: OnceLock<&'static str> = OnceLock::new();
    HASH.get_or_init(|| {
        let migration_sql = include_str!("../../migrations/0002_auth_and_rbac.sql");
        let start = migration_sql
            .find("$argon2id$")
            .expect("0002_auth_and_rbac.sql must contain bootstrap Argon2id hash");
        let rest = &migration_sql[start..];
        let end = rest
            .find('\'')
            .expect("Bootstrap hash literal in 0002_auth_and_rbac.sql must be single-quoted");
        &rest[..end]
    })
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();

    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(format!("Failed to hash password: {}", e)))?
        .to_string();

    Ok(password_hash)
}

pub fn verify_password(password: &str, password_hash: &str) -> Result<bool, AppError> {
    let parsed_hash = match PasswordHash::new(password_hash) {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };

    let argon2 = Argon2::default();
    Ok(argon2
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

/// Cryptographically checks whether a plaintext candidate matches the exposed bootstrap
/// placeholder credential hash from Migration 0002 without embedding plaintext credentials in source.
pub fn is_bootstrap_demonstration_password(password: &str) -> bool {
    if password.len() > 128 {
        return false;
    }
    verify_password(password, bootstrap_0002_hash()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_hash_and_verify() {
        let password = "SuperSecretPassword123!";
        let hash = hash_password(password).expect("Hashing should succeed");
        assert!(hash.starts_with("$argon2id$"));

        assert!(verify_password(password, &hash).unwrap());
        assert!(!verify_password("WrongPassword!", &hash).unwrap());
    }

    #[test]
    fn test_bootstrap_hash_detection_rejects_unrelated_password() {
        assert!(!is_bootstrap_demonstration_password(
            "StrongUniquePassphrase2026!@#"
        ));
    }
}
