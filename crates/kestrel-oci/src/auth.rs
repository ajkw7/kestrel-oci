use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;

use crate::OciError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RegistryCredentials {
    #[default]
    Anonymous,
    Basic {
        username: String,
        password: String,
    },
    BearerToken(String),
}

impl RegistryCredentials {
    /// Decode the `auth` field of a Docker config: base64 of `username:password`.
    pub fn from_docker_auth(encoded: &str) -> Option<Self> {
        let decoded = String::from_utf8(BASE64.decode(encoded.trim()).ok()?).ok()?;
        let (username, password) = decoded.split_once(':')?;
        Some(Self::Basic {
            username: username.to_string(),
            password: password.trim_end_matches('\0').to_string(),
        })
    }

    pub fn authorization_header(&self) -> Option<String> {
        match self {
            Self::Anonymous => None,
            Self::Basic { username, password } => {
                let encoded = BASE64.encode(format!("{username}:{password}"));
                Some(format!("Basic {encoded}"))
            }
            Self::BearerToken(token) => Some(format!("Bearer {token}")),
        }
    }
}

/// Parsed `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

impl BearerChallenge {
    pub fn parse(header_value: &str) -> Option<Self> {
        let trimmed = header_value.trim();
        let rest = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            &trimmed[7..]
        } else {
            return None;
        };

        let mut realm = None;
        let mut service = None;
        let mut scope = None;

        for (k, v) in parse_auth_params(rest) {
            match k.to_ascii_lowercase().as_str() {
                "realm" => realm = Some(v),
                "service" => service = Some(v),
                "scope" => scope = Some(v),
                _ => {}
            }
        }

        Some(Self {
            realm: realm?,
            service,
            scope,
        })
    }

    pub async fn exchange_token(
        &self,
        client: &reqwest::Client,
        credentials: &RegistryCredentials,
    ) -> Result<String, OciError> {
        let mut req = client.get(&self.realm);
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(service) = &self.service {
            query.push(("service", service.as_str()));
        }
        if let Some(scope) = &self.scope {
            query.push(("scope", scope.as_str()));
        }
        if !query.is_empty() {
            req = req.query(&query);
        }
        if let Some(auth) = credentials.authorization_header() {
            if auth.starts_with("Basic ") {
                req = req.header(reqwest::header::AUTHORIZATION, auth);
            }
        }

        let resp = req.send().await.map_err(|source| OciError::Http {
            url: self.realm.clone(),
            source,
        })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OciError::Auth {
                url: self.realm.clone(),
                reason: format!("token endpoint returned {status}: {body}"),
            });
        }

        let token_resp: TokenResponse = resp.json().await.map_err(|source| OciError::Http {
            url: self.realm.clone(),
            source,
        })?;

        token_resp
            .token
            .or(token_resp.access_token)
            .ok_or_else(|| OciError::Auth {
                url: self.realm.clone(),
                reason: "token response missing 'token' and 'access_token' fields".to_string(),
            })
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

fn parse_auth_params(input: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let key_start = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != ',' {
            i += 1;
        }
        let key: String = chars[key_start..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_string();
        if i >= chars.len() || chars[i] != '=' {
            break;
        }
        i += 1; // skip '='

        let value = if i < chars.len() && chars[i] == '"' {
            i += 1; // skip opening '"'
            let mut buf = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                buf.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1; // skip closing '"'
            }
            buf
        } else {
            let val_start = i;
            while i < chars.len() && chars[i] != ',' {
                i += 1;
            }
            chars[val_start..i]
                .iter()
                .collect::<String>()
                .trim()
                .to_string()
        };

        if !key.is_empty() {
            pairs.push((key, value));
        }
    }
    pairs
}
