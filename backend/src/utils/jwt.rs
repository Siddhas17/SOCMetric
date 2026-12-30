use crate::errors::AppError;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    pub username: String,
    pub roles: Vec<String>,
    pub jti: String,
    pub ver: i32,
    pub exp: i64,
    pub iat: i64,
}

pub fn generate_token(
    user_id: Uuid,
    username: &str,
    roles: Vec<String>,
    token_version: i32,
    secret: &str,
    expiration_hours: i64,
) -> Result<(String, String, i64), AppError> {
    let now = Utc::now();
    let expiration = now + Duration::hours(expiration_hours);
    let exp_timestamp = expiration.timestamp();
    let jti = Uuid::new_v4().to_string();

    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        roles,
        jti: jti.clone(),
        ver: token_version,
        exp: exp_timestamp,
        iat: now.timestamp(),
    };

    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| AppError::Internal(format!("Failed to generate JWT: {}", e)))?;

    Ok((token, jti, exp_timestamp))
}

pub fn verify_token(token: &str, secret: &str) -> Result<Claims, AppError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    validation.leeway = 0;

    let token_data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => {
            AppError::Unauthorized("Access token has expired".to_string())
        }
        jsonwebtoken::errors::ErrorKind::InvalidAlgorithmName
        | jsonwebtoken::errors::ErrorKind::InvalidAlgorithm => {
            AppError::Unauthorized("Invalid token algorithm".to_string())
        }
        jsonwebtoken::errors::ErrorKind::InvalidSignature => {
            AppError::Unauthorized("Invalid token signature".to_string())
        }
        _ => AppError::Unauthorized("Invalid or malformed access token".to_string()),
    })?;

    Ok(token_data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jwt_generation_and_verification() {
        let user_id = Uuid::new_v4();
        let username = "sec_admin";
        let roles = vec!["ADMIN".to_string(), "SOC_MANAGER".to_string()];
        let secret = "test_super_secret_jwt_key_1234567890";

        let (token, jti, _) =
            generate_token(user_id, username, roles.clone(), 1, secret, 1).unwrap();
        let claims = verify_token(&token, secret).unwrap();

        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.username, username);
        assert_eq!(claims.roles, roles);
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.ver, 1);
    }

    #[test]
    fn test_jwt_invalid_signature() {
        let user_id = Uuid::new_v4();
        let (token, _, _) = generate_token(
            user_id,
            "analyst",
            vec!["SECURITY_ANALYST".to_string()],
            1,
            "correct_secret",
            1,
        )
        .unwrap();

        let result = verify_token(&token, "wrong_secret");
        assert!(result.is_err());
    }

    #[test]
    fn test_jwt_expired() {
        let user_id = Uuid::new_v4();
        let (token, _, _) = generate_token(
            user_id,
            "analyst",
            vec!["SECURITY_ANALYST".to_string()],
            1,
            "test_secret",
            -1, // Already expired 1 hour ago
        )
        .unwrap();

        let result = verify_token(&token, "test_secret");
        assert!(result.is_err());
        match result.err().unwrap() {
            AppError::Unauthorized(msg) => assert!(msg.contains("expired")),
            _ => panic!("Expected expired unauthorized error"),
        }
    }

    #[test]
    fn test_jwt_malformed_token_rejection() {
        let secret = "test_secret";
        assert!(verify_token("not.a.valid.token", secret).is_err());
        assert!(verify_token("", secret).is_err());
        assert!(verify_token("Bearer 12345", secret).is_err());
    }
}
