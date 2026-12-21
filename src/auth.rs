use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use url::Url;

use crate::config::{DiscordConfig, PublisherConfig};
use crate::crypto::{hmac_sha256, random_hex};

pub const SESSION_COOKIE: &str = "cdn_pub_session";
pub const OAUTH_STATE_COOKIE: &str = "cdn_pub_oauth_state";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionUser {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub guild_id: String,
    pub roles: Vec<String>,
    /// Unix timestamp (seconds) when this session expires.
    pub exp: i64,
}

#[derive(Debug, Deserialize)]
struct DiscordTokenResponse {
    access_token: String,
    #[allow(dead_code)]
    token_type: String,
}

#[derive(Debug, Deserialize)]
struct DiscordUser {
    id: String,
    username: String,
    global_name: Option<String>,
    avatar: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscordGuildMember {
    user: Option<DiscordUser>,
    nick: Option<String>,
    roles: Vec<String>,
}

/// Build the Discord OAuth2 authorization URL and a fresh CSRF `state` token.
pub fn build_authorize_url(discord: &DiscordConfig) -> Result<(String, String)> {
    let state = random_hex(24);
    let mut url = Url::parse("https://discord.com/oauth2/authorize")?;
    url.query_pairs_mut()
        .append_pair("client_id", discord.client_id.trim())
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", discord.redirect_uri.trim())
        .append_pair("scope", "identify guilds.members.read")
        .append_pair("state", &state)
        .append_pair("prompt", "none");
    Ok((url.to_string(), state))
}

#[derive(Debug)]
pub enum AuthFailure {
    NotInGuild,
    MissingRole { username: String },
    DiscordApi(String),
}

/// Exchange an OAuth2 authorization code for a Discord token and verify that the user is
/// in `discord.guild_id` and holds one of `discord.required_role_ids`.
pub async fn complete_discord_oauth(
    http: &reqwest::Client,
    discord: &DiscordConfig,
    code: &str,
    ttl_hours: u64,
) -> std::result::Result<SessionUser, AuthFailure> {
    let form_body: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", discord.client_id.trim())
        .append_pair("client_secret", discord.client_secret.trim())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", discord.redirect_uri.trim())
        .finish();

    let token_resp = http
        .post("https://discord.com/api/v10/oauth2/token")
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
        .map_err(|e| AuthFailure::DiscordApi(format!("token request failed: {e}")))?;

    if !token_resp.status().is_success() {
        let status = token_resp.status();
        let body = token_resp.text().await.unwrap_or_default();
        return Err(AuthFailure::DiscordApi(format!(
            "Discord token exchange returned {status}: {body}"
        )));
    }

    let token: DiscordTokenResponse = token_resp
        .json()
        .await
        .map_err(|e| AuthFailure::DiscordApi(format!("invalid token response JSON: {e}")))?;

    // Check guild membership and roles using the `guilds.members.read` scope (no bot required).
    let member_url = format!(
        "https://discord.com/api/v10/users/@me/guilds/{}/member",
        discord.guild_id.trim()
    );
    let member_resp = http
        .get(&member_url)
        .bearer_auth(&token.access_token)
        .send()
        .await
        .map_err(|e| AuthFailure::DiscordApi(format!("guild member lookup failed: {e}")))?;

    if member_resp.status() == reqwest::StatusCode::NOT_FOUND
        || member_resp.status() == reqwest::StatusCode::FORBIDDEN
    {
        return Err(AuthFailure::NotInGuild);
    }
    if !member_resp.status().is_success() {
        let status = member_resp.status();
        let body = member_resp.text().await.unwrap_or_default();
        return Err(AuthFailure::DiscordApi(format!(
            "Discord member lookup returned {status}: {body}"
        )));
    }

    let member: DiscordGuildMember = member_resp
        .json()
        .await
        .map_err(|e| AuthFailure::DiscordApi(format!("invalid member JSON: {e}")))?;

    let user = match member.user {
        Some(u) => u,
        None => {
            let me_resp = http
                .get("https://discord.com/api/v10/users/@me")
                .bearer_auth(&token.access_token)
                .send()
                .await
                .map_err(|e| AuthFailure::DiscordApi(format!("user lookup failed: {e}")))?;
            if !me_resp.status().is_success() {
                return Err(AuthFailure::DiscordApi(format!(
                    "Discord /users/@me returned {}",
                    me_resp.status()
                )));
            }
            me_resp
                .json()
                .await
                .map_err(|e| AuthFailure::DiscordApi(format!("invalid user JSON: {e}")))?
        }
    };

    if !discord.user_has_required_role(&member.roles) {
        return Err(AuthFailure::MissingRole {
            username: user.username,
        });
    }

    let display_name = member
        .nick
        .or(user.global_name)
        .unwrap_or_else(|| user.username.clone());
    let avatar_url = user.avatar.map(|hash| {
        format!(
            "https://cdn.discordapp.com/avatars/{}/{}.png?size=64",
            user.id, hash
        )
    });

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let exp = now + (ttl_hours as i64) * 3600;

    Ok(SessionUser {
        user_id: user.id,
        username: user.username,
        display_name,
        avatar_url,
        guild_id: discord.guild_id.trim().to_string(),
        roles: member.roles,
        exp,
    })
}

/// Sign a `SessionUser` into `<base64url(json)>.<base64url(hmac)>`.
pub fn sign_session(secret: &str, user: &SessionUser) -> Result<String> {
    let payload = serde_json::to_vec(user).context("serialize session")?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
    let mac = hmac_sha256(secret.as_bytes(), payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verify and decode a signed session token, checking expiration AND current `discordconfig.json`.
pub fn verify_session(
    secret: &str,
    token: &str,
    discord: &DiscordConfig,
) -> Result<SessionUser> {
    let (payload_b64, sig_b64) = token
        .split_once('.')
        .ok_or_else(|| anyhow!("malformed session token"))?;

    let provided_mac = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| anyhow!("invalid signature encoding"))?;
    if provided_mac.len() != 32 {
        return Err(anyhow!("invalid signature length"));
    }
    let expected_mac = hmac_sha256(secret.as_bytes(), payload_b64.as_bytes());
    let eq: bool = expected_mac.ct_eq(&provided_mac[..]).into();
    if !eq {
        return Err(anyhow!("session signature mismatch"));
    }

    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| anyhow!("invalid payload encoding"))?;
    let user: SessionUser = serde_json::from_slice(&payload).context("parse session payload")?;

    let now = OffsetDateTime::now_utc().unix_timestamp();
    if user.exp <= now {
        return Err(anyhow!("session expired"));
    }

    // Re-check guild & role against live `discordconfig.json` so config edits apply immediately.
    if user.guild_id != discord.guild_id.trim() || !discord.user_has_required_role(&user.roles) {
        return Err(anyhow!(
            "session no longer satisfies current discordconfig.json guild/role policy"
        ));
    }

    Ok(user)
}

/// Extract a named cookie value from request headers.
pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(http::header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn make_cookie(name: &str, value: &str, max_age_secs: i64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{sec}")
}

pub fn clear_cookie(name: &str, secure: bool) -> String {
    make_cookie(name, "", 0, secure)
}

/// Verify session from request headers against current `discordconfig.json`.
pub fn authenticate_request(
    headers: &HeaderMap,
    cfg: &PublisherConfig,
) -> Option<SessionUser> {
    let token = get_cookie(headers, SESSION_COOKIE)?;
    let discord = DiscordConfig::load(&cfg.discord_config_path).ok()?;
    verify_session(&cfg.session_secret, &token, &discord).ok()
}

/// Basic CSRF guard for mutating endpoints: require `X-Requested-With: fetch` or matching `Origin`.
pub fn verify_csrf(headers: &HeaderMap, public_origin: &str) -> bool {
    if headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("fetch"))
    {
        return true;
    }
    if let Some(origin) = headers.get(http::header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return origin.trim_end_matches('/').eq_ignore_ascii_case(public_origin.trim_end_matches('/'));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_session_roundtrip() {
        let discord = DiscordConfig {
            client_id: "c".into(),
            client_secret: "s".into(),
            redirect_uri: "https://publish.example.com/auth/discord/callback".into(),
            guild_id: "guild1".into(),
            required_role_id: None,
            required_role_ids: vec!["role1".into()],
        };
        let user = SessionUser {
            user_id: "42".into(),
            username: "tester".into(),
            display_name: "Tester".into(),
            avatar_url: None,
            guild_id: "guild1".into(),
            roles: vec!["role1".into()],
            exp: OffsetDateTime::now_utc().unix_timestamp() + 3600,
        };
        let secret = "0123456789abcdef0123456789abcdef";
        let tok = sign_session(secret, &user).unwrap();
        let decoded = verify_session(secret, &tok, &discord).unwrap();
        assert_eq!(decoded.user_id, "42");

        // Changing required role in discordconfig immediately invalidates the old session.
        let mut updated = discord.clone();
        updated.required_role_ids = vec!["role2".into()];
        assert!(verify_session(secret, &tok, &updated).is_err());

        // Tampering fails signature verification.
        let bad = format!("{tok}x");
        assert!(verify_session(secret, &bad, &discord).is_err());
    }
}
