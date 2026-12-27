//! OPPO（OPlus / HeyTap）账号 SDK、业务授权和健康云接口。
//!
//! SDK 的构建方凭据不进入仓库，必须由构建环境注入；缺少任意一项时
//! [`OPlusBuildKeys::from_env`] 返回 `None`，调用方应关闭 OPPO 账号能力。

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::KeyInit as AeadKeyInit;
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use rand08::rngs::OsRng;
use rand08::RngCore;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, Pkcs1v15Encrypt, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// 官方构建注入的 OPPO 凭据。字段可以是空字符串，但整体未配齐时不可用。
#[derive(Debug, Clone, Copy)]
pub struct OPlusBuildKeys {
    pub business_app_key: &'static str,
    pub sdk_app_key: &'static str,
    pub sdk_transport_key: &'static str,
    pub health_signing_key: &'static str,
}

impl OPlusBuildKeys {
    pub fn from_env() -> Option<Self> {
        let keys = Self {
            business_app_key: option_env!("ASTROBOX_OPLUS_BUSINESS_APP_KEY").unwrap_or(""),
            sdk_app_key: option_env!("ASTROBOX_OPLUS_SDK_APP_KEY").unwrap_or(""),
            sdk_transport_key: option_env!("ASTROBOX_OPLUS_SDK_TRANSPORT_KEY").unwrap_or(""),
            health_signing_key: option_env!("ASTROBOX_OPLUS_HEALTH_SIGNING_KEY").unwrap_or(""),
        };
        [
            keys.business_app_key,
            keys.sdk_app_key,
            keys.sdk_transport_key,
            keys.health_signing_key,
        ]
        .iter()
        .all(|key| !key.is_empty())
        .then_some(keys)
    }

    /// 闭源私有构建注册的凭据优先于构建环境变量。
    pub fn current() -> Option<Self> {
        REGISTERED_KEYS.get().copied().or_else(Self::from_env)
    }

    pub fn register(keys: Self) {
        let _ = REGISTERED_KEYS.set(keys);
    }

    pub fn available() -> bool {
        Self::current().is_some()
    }
}

static REGISTERED_KEYS: OnceLock<OPlusBuildKeys> = OnceLock::new();

const BUSINESS_APP_ID: &str = "30129205";
const BUSINESS_PACKAGE: &str = "com.heytap.health";
const BUSINESS_VERSION: &str = "6.11.10_611314d_261125";
const BUSINESS_VERSION_CODE: &str = "6111000";
const SDK_PACKAGE: &str = "com.oplus.account.open.sdk";
const SDK_ACCOUNT_ID: &str = "31288517";
const SDK_PACKAGE_SIGNATURE: &str = "00e7ec6745698936072925f64fc2a3e8";
const API_ORIGIN: &str = "https://client-uc.heytapmobi.com";
const H5_ORIGIN: &str = "https://muc.heytap.com";
const LOGIN_URL: &str = "https://muc.heytap.com/v3/sdk/login";
const LOGIN_ORIGINS: [&str; 2] = ["https://muc.heytap.com", "https://id.heytap.com"];
const SDK_RSA_PUBLIC_KEY: &str = "30819f300d06092a864886f70d010101050003818d0030818902818100e98125b956467aff1be1fb03177b3acea2435d8aea6ebee323e11549cb8e1bc960eea65e07dfbcfdd3b036e9155d17331ec8b510078aec0c869777108e0e5963596fbf2bdeae17932c0ed385501c3b56539c9488dc613bff603404ba5f09a17a0ebb2d587f76f9b1b4e94ee553725f7bb40b8b27c3e819ed8aecddc1d5e510a90203010001";
const HEALTH_BASE_URL: &str = "https://sport.health.heytapmobi.com/sporthealth/";
const HEALTH_APP_ID: &str = "M2QfBThPRpGcGovBva3ENX";
const HEALTH_APP_KEY_VERSION: &str = "1732499446015";
const HEALTH_EXCHANGE_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkmcwJhGvjed115encxuO5ppvSgAtoJEgIoKyIKsi5KegedN8UsfyiUfUH0tlwV4xbI161XXSzb4q5ifePLIoPQfTpkDNKpThw6bhWTg0FxyQhvcsUVecPR8+VSHDr+candrGwIAepbKq+H7a4R/HMq/9l3jo+bhEZszhj2eTUHa+46JakPNK0D7+qj4oAVUmPg3wtbccnQ1Dn1CZV/BPacm9p/rhrCa6avdiDtwsKcKgAusEhOA9cY543ofnj7993byy6V++ozlQSzhFZjmX93n0iMbBraXT3rpwNseL6F0zWeNJNwK3X9G5w4vOx9DxOus5ZJ0qPm9GWcEryqMs/QIDAQAB";

#[derive(Debug, Clone)]
pub struct OPlusAccountError {
    pub code: &'static str,
    pub server_code: Option<i64>,
}

impl OPlusAccountError {
    fn new(code: &'static str, server_code: Option<i64>) -> Self {
        Self { code, server_code }
    }

    pub fn expired(&self) -> bool {
        matches!(
            self.server_code,
            Some(401 | 4041 | 4042 | 4043 | 4045 | 3040 | 3041)
        )
    }
}

impl std::fmt::Display for OPlusAccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.server_code {
            Some(code) => write!(f, "{} (server code {code})", self.code),
            None => f.write_str(self.code),
        }
    }
}

impl std::error::Error for OPlusAccountError {}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn random_bytes(count: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; count];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn random_hex(bytes: usize) -> String {
    random_bytes(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OPlusAccountSession {
    pub user_id: String,
    pub device_id: String,
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub account_name: String,
    #[serde(default)]
    pub avatar_url: String,
    #[serde(default)]
    pub primary_token: String,
    #[serde(default)]
    pub refresh_ticket: String,
    #[serde(default)]
    pub secondary_tokens: BTreeMap<String, String>,
}

impl OPlusAccountSession {
    pub fn from_login_response(response: &Value) -> Result<Self> {
        let account_token = response
            .get("accountToken")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("Invalid OPlus account response"))?;
        let required = |value: &Value, key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_string)
                .ok_or_else(|| anyhow!("Incomplete OPlus account response"))
        };
        let optional = |value: &Value, key: &str| -> Result<String> {
            match value.get(key) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(text)) => Ok(text.clone()),
                Some(_) => bail!("Invalid OPlus account response"),
            }
        };
        let mut secondary_tokens = BTreeMap::new();
        if let Some(map) = response.get("secondaryTokenMap") {
            let map = map
                .as_object()
                .ok_or_else(|| anyhow!("Invalid OPlus business tokens"))?;
            for (key, value) in map {
                let value = value
                    .as_str()
                    .ok_or_else(|| anyhow!("Invalid OPlus business tokens"))?;
                secondary_tokens.insert(key.clone(), value.to_string());
            }
        }
        let refresh_ticket = if response.get("userToken").is_some() {
            optional(response, "userToken")?
        } else {
            optional(response, "refreshTicket")?
        };
        Ok(Self {
            user_id: required(response, "ssoid")?,
            device_id: required(response, "deviceId")?,
            id_token: required(&Value::Object(account_token.clone()), "idToken")?,
            access_token: required(&Value::Object(account_token.clone()), "accessToken")?,
            refresh_token: required(&Value::Object(account_token.clone()), "refreshToken")?,
            country_code: optional(response, "countryCode")?,
            username: optional(response, "userName")?,
            account_name: optional(response, "accountName")?,
            avatar_url: optional(response, "avatarUrl")?,
            primary_token: optional(response, "primaryToken")?,
            refresh_ticket,
            secondary_tokens,
        })
    }

    pub fn secondary_token_for_package(&self, package: &str) -> Option<&str> {
        self.secondary_tokens
            .get(package)
            .map(String::as_str)
            .filter(|token| !token.trim().is_empty())
    }

    /// 用于再次授权时回填会话的厂商字段结构。
    pub fn to_login_response(&self) -> Value {
        let mut account_token = Map::new();
        account_token.insert("idToken".into(), Value::String(self.id_token.clone()));
        account_token.insert("accessToken".into(), Value::String(self.access_token.clone()));
        account_token.insert("refreshToken".into(), Value::String(self.refresh_token.clone()));
        let mut response = Map::new();
        response.insert("ssoid".into(), Value::String(self.user_id.clone()));
        response.insert("deviceId".into(), Value::String(self.device_id.clone()));
        response.insert("accountToken".into(), Value::Object(account_token));
        response.insert("countryCode".into(), Value::String(self.country_code.clone()));
        response.insert("userName".into(), Value::String(self.username.clone()));
        response.insert("accountName".into(), Value::String(self.account_name.clone()));
        response.insert("avatarUrl".into(), Value::String(self.avatar_url.clone()));
        response.insert("primaryToken".into(), Value::String(self.primary_token.clone()));
        response.insert("userToken".into(), Value::String(self.refresh_ticket.clone()));
        response.insert(
            "secondaryTokenMap".into(),
            Value::Object(
                self.secondary_tokens
                    .iter()
                    .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                    .collect(),
            ),
        );
        Value::Object(response)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OPlusBusinessAuthorization {
    pub user_id: String,
    pub device_id: String,
    pub access_token: String,
    pub id_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub access_expires_at_ms: Option<i64>,
    #[serde(default)]
    pub refresh_expires_at_ms: Option<i64>,
    #[serde(default)]
    pub access_refresh_advance_seconds: Option<i64>,
    #[serde(default)]
    pub refresh_advance_seconds: Option<i64>,
}

impl OPlusBusinessAuthorization {
    pub fn from_sdk_response(
        response: &Value,
        user_id: &str,
        device_id: &str,
    ) -> Result<Self> {
        ensure!(
            !user_id.is_empty() && !device_id.is_empty(),
            "Invalid OPlus business authorization"
        );
        let token = response
            .get("v3BizTokenResp")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("Invalid OPlus business authorization"))?;
        let required = |key: &str| -> Result<String> {
            token
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .ok_or_else(|| anyhow!("Incomplete OPlus business authorization"))
        };
        let optional_integer = |key: &str| -> Result<Option<i64>> {
            match token.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Number(number)) => number
                    .as_i64()
                    .map(Some)
                    .ok_or_else(|| anyhow!("Invalid OPlus authorization lifetime")),
                Some(Value::String(text)) => text
                    .parse::<i64>()
                    .map(Some)
                    .map_err(|_| anyhow!("Invalid OPlus authorization lifetime")),
                Some(_) => bail!("Invalid OPlus authorization lifetime"),
            }
        };
        Ok(Self {
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
            access_token: required("accessToken")?,
            id_token: required("idToken")?,
            refresh_token: required("refreshToken")?,
            access_expires_at_ms: optional_integer("accessTokenExp")?,
            refresh_expires_at_ms: optional_integer("refreshTokenExp")?,
            access_refresh_advance_seconds: optional_integer("accessTokenRfAdv")?,
            refresh_advance_seconds: optional_integer("refreshTokenRfAdv")?,
        })
    }

    pub fn usable_at(&self, now_ms: i64) -> bool {
        let access = self.access_expires_at_ms.unwrap_or(0);
        let refresh = self.refresh_expires_at_ms.unwrap_or(0);
        let access_deadline = access - self.access_refresh_advance_seconds.unwrap_or(0) * 1000;
        let refresh_deadline = refresh - self.refresh_advance_seconds.unwrap_or(0) * 1000;
        if access_deadline < 0 || refresh_deadline < 0 {
            return true;
        }
        if access == 0 && refresh == 0 {
            return false;
        }
        now_ms < access_deadline && now_ms < refresh_deadline
    }

    pub fn to_sdk_response(&self) -> Value {
        let mut token = Map::new();
        token.insert("accessToken".into(), Value::String(self.access_token.clone()));
        token.insert("idToken".into(), Value::String(self.id_token.clone()));
        token.insert("refreshToken".into(), Value::String(self.refresh_token.clone()));
        if let Some(value) = self.access_expires_at_ms {
            token.insert("accessTokenExp".into(), Value::from(value));
        }
        if let Some(value) = self.refresh_expires_at_ms {
            token.insert("refreshTokenExp".into(), Value::from(value));
        }
        if let Some(value) = self.access_refresh_advance_seconds {
            token.insert("accessTokenRfAdv".into(), Value::from(value));
        }
        if let Some(value) = self.refresh_advance_seconds {
            token.insert("refreshTokenRfAdv".into(), Value::from(value));
        }
        serde_json::json!({
            "userId": self.user_id,
            "deviceId": self.device_id,
            "v3BizTokenResp": token,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OPlusAccountLoginRequest {
    pub provider: String,
    pub authorization_required: bool,
    pub attempt_id: String,
    pub url: String,
    pub api_domain: String,
    pub origins: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub context: Value,
    pub environment: String,
}

pub struct OPlusAccountSdkContext {
    pub installation_id: String,
    pub device_id: String,
    pub locale: String,
    pub time_zone: String,
}

impl OPlusAccountSdkContext {
    pub fn current(installation_id: &str, device_id: &str) -> Self {
        Self {
            installation_id: installation_id.to_string(),
            device_id: device_id.to_string(),
            locale: "zh-CN".to_string(),
            time_zone: "GMT+08:00".to_string(),
        }
    }

    pub fn account_language_for(locale: &str) -> String {
        let tag = locale.replace('_', "-");
        let lower = tag.to_ascii_lowercase();
        if lower.starts_with("zh") {
            if ["-hant", "-tw", "-hk", "-mo"]
                .iter()
                .any(|suffix| lower.contains(suffix))
            {
                "zh-TW".to_string()
            } else {
                "zh-CN".to_string()
            }
        } else {
            tag
        }
    }

    pub fn headers(
        &self,
        keys: &OPlusBuildKeys,
        trace_id: &str,
    ) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        let mut insert = |key: &str, value: String| {
            headers.insert(key.to_string(), value);
        };
        insert("X-Device-ClientType", "ANDROIDSDK".into());
        insert("X-App-DeviceId", self.device_id.clone());
        insert("X-App-AcAppKey", keys.sdk_app_key.into());
        insert("X-Context-Country", "CN".into());
        insert("X-Context-MaskRegion", "CN".into());
        insert("X-Device-Brand", "heytap".into());
        insert("X-Context-TimeZone", self.time_zone.clone());
        insert("X-Context-Locale", self.locale.replace('-', "_"));
        insert("X-App-AcPackage", SDK_PACKAGE.into());
        insert("X-App-AcVersion", "3.1.0".into());
        insert("X-App-OverseaClient", "false".into());
        insert("X-App-HostPackage", BUSINESS_PACKAGE.into());
        insert("X-App-HostVersion", BUSINESS_VERSION.into());
        insert("X-Biz-Package", BUSINESS_PACKAGE.into());
        insert("X-Biz-Version", BUSINESS_VERSION.into());
        insert("X-Biz-Version-Code", BUSINESS_VERSION_CODE.into());
        insert("X-Biz-AppKey", keys.business_app_key.into());
        insert("X-Biz-AppId", BUSINESS_APP_ID.into());
        insert("X-Biz-TraceId", trace_id.into());
        insert("X-App-TraceId", trace_id.into());
        insert("X-SDK-TYPE", "open".into());
        insert("X-SDK-VERSION", "3.1.0".into());
        insert("X-Sys-DUID", self.installation_id.clone());
        headers
    }

    pub fn client_context(&self) -> Value {
        serde_json::json!({
            "GUID": self.installation_id,
            "model": "",
            "deviceId": self.device_id,
            "ColorOsVersion": "0",
            "packageName": BUSINESS_PACKAGE,
            "fromPackageName": BUSINESS_PACKAGE,
            "appVersion": BUSINESS_VERSION,
            "openId": self.installation_id,
            "language": self.locale.split('-').next().unwrap_or("zh"),
            "languageTag": Self::account_language_for(&self.locale),
            "deviceRegion": "CN",
            "locale": self.locale.replace('-', "_"),
            "timeZone": self.time_zone,
            "isHTExp": false,
        })
    }

    pub fn environment(&self) -> String {
        serde_json::json!({
            "appId": SDK_ACCOUNT_ID,
            "deviceId": if self.device_id.is_empty() { self.installation_id.as_str() } else { self.device_id.as_str() },
            "pkgName": SDK_PACKAGE,
            "pkgNameSign": SDK_PACKAGE_SIGNATURE,
            "envParam": "",
        })
        .to_string()
    }
}

pub fn login_url() -> &'static str {
    LOGIN_URL
}

pub fn api_origin() -> &'static str {
    API_ORIGIN
}

pub fn h5_origin() -> &'static str {
    H5_ORIGIN
}

pub fn login_origins() -> &'static [&'static str] {
    &LOGIN_ORIGINS
}

pub fn new_installation_id() -> String {
    format!("{BUSINESS_PACKAGE}{}", random_hex(16))
}

pub fn new_attempt_id() -> String {
    random_hex(16)
}

/// 构造给登录页宿主使用的一次性授权请求。
pub fn build_login_request(
    context: &OPlusAccountSdkContext,
    attempt_id: &str,
) -> Result<OPlusAccountLoginRequest> {
    let keys = OPlusBuildKeys::current().ok_or_else(|| anyhow!("unofficial_build"))?;
    let trace_id = format!("{BUSINESS_APP_ID}_login_{}_{}", now_ms(), random_hex(4));
    Ok(OPlusAccountLoginRequest {
        provider: "oplus".to_string(),
        authorization_required: true,
        attempt_id: attempt_id.to_string(),
        url: LOGIN_URL.to_string(),
        api_domain: format!("{API_ORIGIN}/"),
        origins: LOGIN_ORIGINS.iter().map(|origin| origin.to_string()).collect(),
        headers: context.headers(&keys, &trace_id),
        context: context.client_context(),
        environment: context.environment(),
    })
}

fn aes_ctr_crypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ensure!(key.len() == 32 && iv.len() == 16, "Invalid OPlus envelope key");
    let mut cipher = ctr::Ctr128BE::<aes08::Aes256>::new(key.into(), iv.into());
    let mut output = data.to_vec();
    cipher.apply_keystream(&mut output);
    Ok(output)
}

fn rsa_oaep_wrap(public_key: &RsaPublicKey, plaintext: &[u8]) -> Result<String> {
    let encrypted = public_key
        .encrypt(&mut OsRng, Oaep::new::<sha1_10::Sha1>(), plaintext)
        .map_err(|_| anyhow!("OPlus SDK envelope encryption failed"))?;
    Ok(STANDARD.encode(encrypted))
}

fn hmac_sha1_base64(key: &[u8], data: &[u8]) -> Result<String> {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key)
        .map_err(|_| anyhow!("Invalid OPlus SDK signing key"))?;
    mac.update(data);
    Ok(STANDARD.encode(mac.finalize().into_bytes()))
}

fn sdk_trace_id(kind: &str) -> String {
    let suffix = random_hex(4);
    format!("{BUSINESS_APP_ID}_{kind}_{}_{suffix}", now_ms())
}

/// 账号 SDK 的加密传输客户端。
pub struct OPlusAccountSdkClient {
    configuration: Mutex<Option<Value>>,
    public_key_der: Mutex<Vec<u8>>,
}

impl Default for OPlusAccountSdkClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OPlusAccountSdkClient {
    pub fn new() -> Self {
        Self {
            configuration: Mutex::new(None),
            public_key_der: Mutex::new(hex::decode(SDK_RSA_PUBLIC_KEY).unwrap_or_default()),
        }
    }

    fn public_key(&self) -> Result<RsaPublicKey> {
        let der = self.public_key_der.lock().map_err(|_| anyhow!("OPlus SDK key lock poisoned"))?.clone();
        RsaPublicKey::from_public_key_der(&der).context("Invalid OPlus SDK public key")
    }

    fn set_public_key_der(&self, der: Vec<u8>) -> Result<()> {
        RsaPublicKey::from_public_key_der(&der).context("Invalid rotated OPlus SDK public key")?;
        *self.public_key_der.lock().map_err(|_| anyhow!("OPlus SDK key lock poisoned"))? = der;
        Ok(())
    }

    pub async fn initialize(&self, context: &OPlusAccountSdkContext) -> Result<Value, OPlusAccountError> {
        if let Ok(cache) = self.configuration.lock() {
            if let Some(value) = cache.as_ref() {
                return Ok(value.clone());
            }
        }
        let value = self
            .post(
                "config/system-configurations",
                &serde_json::json!({ "configType": "OPEN_SDK", "version": 0 }),
                context,
                &BTreeMap::new(),
            )
            .await?;
        if let Ok(mut cache) = self.configuration.lock() {
            *cache = Some(value.clone());
        }
        Ok(value)
    }

    async fn post(
        &self,
        path: &str,
        body: &Value,
        context: &OPlusAccountSdkContext,
        authentication: &BTreeMap<String, String>,
    ) -> Result<Value, OPlusAccountError> {
        let keys = OPlusBuildKeys::current().ok_or_else(|| OPlusAccountError::new("unofficial_build", None))?;
        // 请求体先按明文摘要签名，再生成一次性 AES-CTR 信封。
        let plaintext = serde_json::to_string(body).map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
        let url = format!("{API_ORIGIN}/{path}");
        // 状态 222 会轮换 SDK 公钥，最多用新公钥重试一次。
        for attempt in 0..2 {
            let key = random_bytes(32);
            let iv = random_bytes(16);
            let time = now_ms().to_string();
            let digest = Md5::digest(plaintext.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let canonical = format!(
                "requestBody={digest}&requestTime={time}&signAlgorithm=HMAC1_SK{}",
                keys.sdk_app_key
            );
            let signature = hmac_sha1_base64(keys.sdk_transport_key.as_bytes(), canonical.as_bytes())
                .map_err(|_| OPlusAccountError::new("oplus_account_authorization_failed", None))?;
            let public_key = self.public_key().map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            let wrapped_key = rsa_oaep_wrap(&public_key, &key)
                .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            let wrapped_iv = rsa_oaep_wrap(&public_key, &iv)
                .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            let ciphertext = aes_ctr_crypt(&key, &iv, plaintext.as_bytes())
                .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            let encrypted = format!("{wrapped_key}.{wrapped_iv}.{}", STANDARD.encode(ciphertext));
            let client = hostio::http::Client::builder()
                .redirect(hostio::http::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(20))
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|_| OPlusAccountError::new("oplus_account_network_failed", None))?;
            let mut request = client
                .post(&url)
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("X-Sign-Key", keys.sdk_app_key)
                .header("X-Sign-Algorithm", "HMAC1_SK")
                .header("X-RequestTime", &time)
                .header("X-Sign", &signature)
                .header("X-Envelope-Version", "V1")
                .header("Accept-Language", &context.locale)
                .header("X-LanguageTag", OPlusAccountSdkContext::account_language_for(&context.locale));
            for (name, value) in context.headers(&keys, &sdk_trace_id("request")) {
                request = request.header(name, value);
            }
            for (name, value) in authentication {
                request = request.header(name, value);
            }
            let response = request
                .body(encrypted)
                .send()
                .await
                .map_err(|_| OPlusAccountError::new("oplus_account_network_failed", None))?;
            let status = response.status().as_u16();
            let raw = response
                .text()
                .await
                .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            // 222 返回新公钥；233 为明文错误体，其余按本次密钥解密。
            if status == 222 && attempt == 0 {
                let der = STANDARD
                    .decode(raw.trim())
                    .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
                self.set_public_key_der(der)
                    .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
                continue;
            }
            let decoded_text = if status == 233 {
                raw
            } else {
                let ciphertext = STANDARD
                    .decode(raw.trim())
                    .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
                let plaintext = aes_ctr_crypt(&key, &iv, &ciphertext)
                    .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
                String::from_utf8(plaintext)
                    .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?
            };
            let decoded: Value = serde_json::from_str(&decoded_text)
                .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            // 业务码 200 才返回 data，其余保留服务端码供过期判断。
            let code = decoded
                .get("code")
                .and_then(Value::as_i64)
                .ok_or_else(|| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            if code != 200 {
                return Err(OPlusAccountError::new("oplus_account_authorization_failed", Some(code)));
            }
            let data = decoded
                .get("data")
                .and_then(Value::as_object)
                .ok_or_else(|| OPlusAccountError::new("oplus_account_response_invalid", None))?;
            return Ok(Value::Object(data.clone()));
        }
        Err(OPlusAccountError::new("oplus_account_response_invalid", None))
    }

    pub async fn authorize(
        &self,
        session: &OPlusAccountSession,
        context: &OPlusAccountSdkContext,
    ) -> Result<OPlusBusinessAuthorization, OPlusAccountError> {
        self.initialize(context).await?;
        let mut authentication = BTreeMap::new();
        authentication.insert("X-AcIdToken".into(), session.id_token.clone());
        let data = self
            .post(
                "authorization/v1/token/authorize",
                &serde_json::json!({ "envInfo": context.environment() }),
                context,
                &authentication,
            )
            .await?;
        OPlusBusinessAuthorization::from_sdk_response(&data, &session.user_id, &session.device_id)
            .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))
    }

    pub async fn refresh(
        &self,
        session: &OPlusAccountSession,
        context: &OPlusAccountSdkContext,
    ) -> Result<OPlusAccountSession, OPlusAccountError> {
        self.initialize(context).await?;
        let mut authentication = BTreeMap::new();
        authentication.insert("X-Token".into(), session.access_token.clone());
        authentication.insert("X-AcRefreshToken".into(), session.refresh_token.clone());
        if !session.primary_token.is_empty() {
            authentication.insert("X-AcPrimaryToken".into(), session.primary_token.clone());
        }
        if !session.refresh_ticket.is_empty() {
            authentication.insert("X-AcRefreshTicket".into(), session.refresh_ticket.clone());
        }
        let data = self
            .post(
                "authorization/v1/token/refresh",
                &serde_json::json!({
                    "ssoid": session.user_id,
                    "packages": [BUSINESS_PACKAGE],
                    "envInfo": context.environment(),
                }),
                context,
                &authentication,
            )
            .await?;
        let token = data
            .get("v3TokenResp")
            .and_then(Value::as_object)
            .ok_or_else(|| OPlusAccountError::new("oplus_account_response_invalid", None))?;
        let mut response = session
            .to_login_response()
            .as_object()
            .cloned()
            .unwrap_or_default();
        response.insert("accountToken".into(), Value::Object(token.clone()));
        if let Some(device_id) = data.get("deviceId").and_then(Value::as_str) {
            if !device_id.is_empty() {
                response.insert("deviceId".into(), Value::String(device_id.to_string()));
            }
        }
        if let Some(secondary) = data.get("secondaryTokenMap") {
            response.insert("secondaryTokenMap".into(), secondary.clone());
        }
        OPlusAccountSession::from_login_response(&Value::Object(response))
            .map_err(|_| OPlusAccountError::new("oplus_account_response_invalid", None))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OPlusCloudDevice {
    pub fields: Map<String, Value>,
}

impl OPlusCloudDevice {
    pub fn from_json(json: &Map<String, Value>) -> Result<Self> {
        for field in ["deviceUniqueId", "model"] {
            ensure!(
                json.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.trim().is_empty()),
                "Invalid OPlus cloud device"
            );
        }
        for field in ["mac", "microMac", "bleSecretMetadata", "deviceName"] {
            ensure!(
                matches!(json.get(field), None | Some(Value::Null) | Some(Value::String(_))),
                "Invalid OPlus cloud device field"
            );
        }
        Ok(Self { fields: json.clone() })
    }

    fn string(&self, key: &str) -> &str {
        self.fields.get(key).and_then(Value::as_str).unwrap_or("")
    }

    pub fn id(&self) -> String {
        self.string("deviceUniqueId").to_string()
    }

    pub fn model(&self) -> String {
        self.string("model").to_string()
    }

    pub fn address(&self) -> String {
        let mac_regex = |value: &str| {
            let parts: Vec<&str> = value.split([':', '-']).collect();
            parts.len() == 6
                && parts.iter().all(|part| {
                    part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        };
        let id = self.id();
        let canonical = |value: &str| {
            if mac_regex(value) {
                value.to_ascii_uppercase().replace('-', ":")
            } else {
                value.to_string()
            }
        };
        if mac_regex(id.trim()) {
            return canonical(id.trim());
        }
        for value in [self.string("mac"), self.string("microMac")] {
            let value = value.trim();
            if !value.is_empty() {
                return canonical(value);
            }
        }
        id
    }

    pub fn name(&self) -> String {
        let name = self.string("deviceName").trim();
        if name.is_empty() {
            self.model()
        } else {
            name.to_string()
        }
    }

    pub fn link_metadata(&self) -> String {
        self.string("bleSecretMetadata").to_string()
    }
}

fn cloud_gcm_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    fn encrypt<C>(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>
    where
        C: AeadKeyInit + aes_gcm::aead::Aead,
    {
        let cipher = C::new_from_slice(key).map_err(|_| anyhow!("Invalid health cloud key"))?;
        cipher
            .encrypt(aes_gcm::Nonce::from_slice(iv), plaintext)
            .map_err(|_| anyhow!("Invalid health cloud ciphertext"))
    }
    match key.len() {
        16 => encrypt::<Aes128Gcm16>(key, iv, plaintext),
        32 => encrypt::<Aes256Gcm16>(key, iv, plaintext),
        _ => bail!("Invalid health cloud key"),
    }
}

type Aes128Gcm16 = aes_gcm::AesGcm<aes08::Aes128, aes_gcm::aead::consts::U16>;
type Aes256Gcm16 = aes_gcm::AesGcm<aes08::Aes256, aes_gcm::aead::consts::U16>;

fn cloud_gcm_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    fn decrypt<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>
    where
        C: AeadKeyInit + aes_gcm::aead::Aead,
    {
        let cipher = C::new_from_slice(key).map_err(|_| anyhow!("Invalid health cloud key"))?;
        cipher
            .decrypt(aes_gcm::Nonce::from_slice(iv), ciphertext)
            .map_err(|_| anyhow!("Invalid health cloud ciphertext"))
    }
    match key.len() {
        16 => decrypt::<Aes128Gcm16>(key, iv, ciphertext),
        32 => decrypt::<Aes256Gcm16>(key, iv, ciphertext),
        _ => bail!("Invalid health cloud key"),
    }
}

fn cloud_encrypt(key: &str, data: &Value) -> Result<String> {
    let iv = random_bytes(16);
    let plaintext = serde_json::to_vec(data)?;
    let encrypted = cloud_gcm_encrypt(key.as_bytes(), &iv, &plaintext)?;
    let mut bytes = iv;
    bytes.extend_from_slice(&encrypted);
    Ok(STANDARD.encode(bytes))
}

fn cloud_decrypt(key: &str, body: &str) -> Result<Value> {
    let compact: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
    let bytes = STANDARD.decode(compact)?;
    ensure!(bytes.len() >= 32, "Invalid health cloud ciphertext");
    let plaintext = cloud_gcm_decrypt(key.as_bytes(), &bytes[..16], &bytes[16..])?;
    Ok(serde_json::from_slice(&plaintext)?)
}

fn cloud_exchange_request(public_key_b64: &str, data: &Value) -> Result<String> {
    let der = STANDARD.decode(public_key_b64)?;
    let public_key = RsaPublicKey::from_public_key_der(&der)?;
    let plaintext = serde_json::to_vec(data)?;
    let encrypted = public_key
        .encrypt(&mut OsRng, Pkcs1v15Encrypt, &plaintext)
        .map_err(|_| anyhow!("OPlus cloud key exchange failed"))?;
    Ok(STANDARD.encode(encrypted))
}

/// 中国区 OPPO 健康云的设备查询与绑定客户端。
pub struct OPlusHealthCloudClient {
    key: Mutex<Option<(String, String, String, i64)>>,
    exchange_public_key: Mutex<String>,
    public_key_version: Mutex<String>,
}

impl Default for OPlusHealthCloudClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OPlusHealthCloudClient {
    pub fn new() -> Self {
        Self {
            key: Mutex::new(None),
            exchange_public_key: Mutex::new(HEALTH_EXCHANGE_PUBLIC_KEY.to_string()),
            public_key_version: Mutex::new(HEALTH_APP_KEY_VERSION.to_string()),
        }
    }

    fn headers(
        &self,
        keys: &OPlusBuildKeys,
        grant: &OPlusBusinessAuthorization,
        body: &str,
    ) -> Result<BTreeMap<String, String>> {
        let mut signed = BTreeMap::new();
        signed.insert("appid".to_string(), HEALTH_APP_ID.to_string());
        signed.insert("nonce".to_string(), random_hex(16));
        signed.insert("timestamp".to_string(), now_ms().to_string());
        signed.insert("app-version".to_string(), BUSINESS_VERSION_CODE.to_string());
        signed.insert("token".to_string(), grant.access_token.clone());
        signed.insert("app-package".to_string(), BUSINESS_PACKAGE.to_string());
        signed.insert("token-auth-id".to_string(), grant.device_id.clone());
        signed.insert("os-type".to_string(), "1".to_string());
        signed.insert("lang".to_string(), "zh-CN".to_string());
        signed.insert("risk-sign".to_string(), "2".to_string());
        let canonical = signed
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let compact: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(keys.health_signing_key.as_bytes())
            .map_err(|_| anyhow!("Invalid health signing key"))?;
        mac.update(format!("{canonical}{compact}").as_bytes());
        let signature = STANDARD.encode(mac.finalize().into_bytes());
        let mut headers = signed;
        headers.insert("signature".to_string(), signature);
        headers.insert("versionName".to_string(), BUSINESS_VERSION.to_string());
        headers.insert(
            "app-key-version".to_string(),
            self.public_key_version
                .lock()
                .map_err(|_| anyhow!("cloud key lock poisoned"))?
                .clone(),
        );
        Ok(headers)
    }

    async fn request_raw(
        &self,
        grant: &OPlusBusinessAuthorization,
        path: &str,
        body: &str,
        key: &str,
        allow_key_rotation: bool,
    ) -> Result<Value> {
        let keys = OPlusBuildKeys::current().ok_or_else(|| anyhow!("unofficial_build"))?;
        let client = hostio::http::Client::builder()
            .redirect(hostio::http::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(20))
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        let mut request = client
            .post(format!("{HEALTH_BASE_URL}{path}"))
            .header("Content-Type", "application/json");
        for (name, value) in self.headers(&keys, grant, body)? {
            request = request.header(name, value);
        }
        let raw = request
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| anyhow!("oplus_account_network_failed"))?
            .text()
            .await
            .map_err(|_| anyhow!("oplus_account_response_invalid"))?;
        let mut envelope: Value =
            serde_json::from_str(&raw).map_err(|_| anyhow!("oplus_account_response_invalid"))?;
        let error_code = envelope
            .get("errorCode")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("oplus_account_response_invalid"))?;
        if allow_key_rotation && error_code == 22702 {
            if let Some(payload) = envelope.get("body").and_then(Value::as_str) {
                let decoded = cloud_decrypt(key, payload).or_else(|_| -> Result<Value> {
                    serde_json::from_str::<Value>(payload).map_err(anyhow::Error::from)
                });
                if let Ok(decoded) = decoded {
                    envelope["body"] = decoded;
                }
            }
            return Ok(envelope);
        }
        if error_code != 0 {
            return Err(anyhow!("oplus_account_authorization_failed ({error_code})"));
        }
        if let Some(payload) = envelope.get("body").and_then(Value::as_str) {
            if !payload.is_empty() && payload != "null" {
                envelope["body"] = cloud_decrypt(key, payload)?;
            }
        }
        Ok(envelope)
    }

    async fn cloud_key(&self, grant: &OPlusBusinessAuthorization) -> Result<String> {
        if let Ok(cache) = self.key.lock() {
            if let Some((access, device, key, created)) = cache.as_ref() {
                if access == &grant.access_token
                    && device == &grant.device_id
                    && now_ms() - created < 24 * 60 * 60 * 1000
                {
                    return Ok(key.clone());
                }
            }
        }
        let mut last_error = anyhow!("oplus_account_response_invalid");
        for attempt in 0..2 {
            let bootstrap = random_hex(16);
            let public_key = self
                .exchange_public_key
                .lock()
                .map_err(|_| anyhow!("cloud key lock poisoned"))?
                .clone();
            let request = serde_json::json!({
                "encryptionAlgorithm": 4,
                "symmetricKey": bootstrap,
                "firstExchangeKey": 1,
                "mobileUniqueId": "0000000000000000",
            });
            let body = cloud_exchange_request(&public_key, &request)?;
            let response = self
                .request_raw(
                    grant,
                    "v1/c2s/encrypt/exchangeSymmetricKey",
                    &body,
                    &bootstrap,
                    true,
                )
                .await?;
            let error_code = response.get("errorCode").and_then(Value::as_i64).unwrap_or(-1);
            let Some(data) = response.get("body").and_then(Value::as_object) else {
                last_error = anyhow!("oplus_account_response_invalid");
                continue;
            };
            if error_code == 22702 && attempt == 0 {
                if let (Some(key), Some(version)) = (
                    data.get("publicKey").and_then(Value::as_str),
                    data.get("publicKeyVersion").and_then(Value::as_i64),
                ) {
                    *self
                        .exchange_public_key
                        .lock()
                        .map_err(|_| anyhow!("cloud key lock poisoned"))? = key.to_string();
                    *self
                        .public_key_version
                        .lock()
                        .map_err(|_| anyhow!("cloud key lock poisoned"))? = version.to_string();
                    continue;
                }
            }
            if error_code == 0 {
                if let Some(key) = data.get("symmetricKey").and_then(Value::as_str) {
                    if [16usize, 32].contains(&key.len()) {
                        *self.key.lock().map_err(|_| anyhow!("cloud key lock poisoned"))? =
                            Some((grant.access_token.clone(), grant.device_id.clone(), key.to_string(), now_ms()));
                        return Ok(key.to_string());
                    }
                }
            }
            last_error = anyhow!("oplus_account_response_invalid");
        }
        Err(last_error)
    }

    async fn post(
        &self,
        grant: &OPlusBusinessAuthorization,
        path: &str,
        data: Option<&Value>,
    ) -> Result<Value> {
        let key = self.cloud_key(grant).await?;
        let body = match data {
            Some(data) => cloud_encrypt(&key, data)?,
            None => String::new(),
        };
        let response = self.request_raw(grant, path, &body, &key, false).await?;
        Ok(response.get("body").cloned().unwrap_or(Value::Null))
    }

    pub async fn devices(
        &self,
        grant: &OPlusBusinessAuthorization,
    ) -> Result<Vec<OPlusCloudDevice>> {
        let body = self
            .post(grant, "v3/c2s/device/queryUserDeviceList", None)
            .await?;
        let rows = body
            .as_array()
            .ok_or_else(|| anyhow!("oplus_account_response_invalid"))?;
        rows.iter()
            .map(|row| {
                let map = row
                    .as_object()
                    .ok_or_else(|| anyhow!("oplus_account_response_invalid"))?;
                OPlusCloudDevice::from_json(map)
            })
            .collect()
    }

    pub async fn bind_key(
        &self,
        grant: &OPlusBusinessAuthorization,
        device_unique_id: &str,
    ) -> Result<String> {
        let body = self
            .post(
                grant,
                "v2/c2s/device/getBindKey",
                Some(&serde_json::json!({ "deviceUniqueId": device_unique_id })),
            )
            .await?;
        body.get("key")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("oplus_account_response_invalid"))
    }

    pub async fn bind_device(
        &self,
        grant: &OPlusBusinessAuthorization,
        detail: &Value,
        secondary: bool,
    ) -> Result<String> {
        let detail = detail
            .as_object()
            .ok_or_else(|| anyhow!("Incomplete OPlus binding response"))?;
        for key in ["deviceUniqueId", "model", "bindKey", "sign"] {
            ensure!(
                detail
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()),
                "Incomplete OPlus binding response"
            );
        }
        let body = self
            .post(
                grant,
                if secondary {
                    "v2/c2s/device/bindSecondaryDevice"
                } else {
                    "v2/c2s/device/bindDeviceWithRegisterWarranty"
                },
                Some(&Value::Object(detail.clone())),
            )
            .await?;
        body.get("ssoid")
            .and_then(Value::as_str)
            .filter(|ssoid| !ssoid.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("oplus_account_response_invalid"))
    }
}

/// 把云设备记录映射成前端设备列表使用的统一摘要。
pub fn cloud_device_summary(device: &OPlusCloudDevice) -> HashMap<String, Value> {
    let mut summary = HashMap::new();
    summary.insert("id".into(), Value::String(device.id()));
    summary.insert("model".into(), Value::String(device.model()));
    summary.insert("address".into(), Value::String(device.address()));
    summary.insert("name".into(), Value::String(device.name()));
    summary.insert("linkMetadata".into(), Value::String(device.link_metadata()));
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_account_session_and_public_profile_fields() {
        let response = serde_json::json!({
            "ssoid": "user-1",
            "deviceId": "device-1",
            "accountToken": {
                "idToken": "id",
                "accessToken": "access",
                "refreshToken": "refresh"
            },
            "countryCode": "CN",
            "userName": "name",
            "avatarUrl": "https://example.test/avatar.png",
            "refreshTicket": "ticket",
            "secondaryTokenMap": { "pkg": "secondary" }
        });
        let session = OPlusAccountSession::from_login_response(&response).unwrap();
        assert_eq!(session.user_id, "user-1");
        assert_eq!(session.refresh_ticket, "ticket");
        assert_eq!(session.secondary_token_for_package("pkg"), Some("secondary"));
        assert!(OPlusAccountSession::from_login_response(&serde_json::json!({})).is_err());
        let round_trip = OPlusAccountSession::from_login_response(&session.to_login_response()).unwrap();
        assert_eq!(round_trip.to_login_response(), session.to_login_response());
    }

    #[test]
    fn business_authorization_honors_reference_expiry_bounds() {
        let response = serde_json::json!({
            "v3BizTokenResp": {
                "accessToken": "a",
                "idToken": "i",
                "refreshToken": "r",
                "accessTokenExp": 10_000,
                "refreshTokenExp": 20_000,
                "accessTokenRfAdv": 1,
                "refreshTokenRfAdv": 1
            }
        });
        let business = OPlusBusinessAuthorization::from_sdk_response(&response, "u", "d").unwrap();
        assert!(business.usable_at(8_000));
        assert!(!business.usable_at(9_500));
        let none = serde_json::json!({
            "v3BizTokenResp": { "accessToken": "a", "idToken": "i", "refreshToken": "r" }
        });
        let business = OPlusBusinessAuthorization::from_sdk_response(&none, "u", "d").unwrap();
        assert!(!business.usable_at(1));
    }

    #[test]
    fn health_cloud_cipher_round_trips() {
        for key in [
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdef",
        ] {
            let value = serde_json::json!({ "name": "OPPO Watch S", "ok": true });
            let encrypted = cloud_encrypt(key, &value).unwrap();
            assert_eq!(cloud_decrypt(key, &encrypted).unwrap(), value);
            assert!(cloud_decrypt(key, &encrypted[..encrypted.len() - 4]).is_err());
        }
    }

    #[test]
    fn cloud_device_uses_first_available_mac_and_falls_back_to_name() {
        let device = OPlusCloudDevice::from_json(
            serde_json::json!({
                "deviceUniqueId": "device-1",
                "model": "OWW262",
                "mac": "aa:bb:cc:dd:ee:ff",
                "deviceName": "My Watch"
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(device.address(), "AA:BB:CC:DD:EE:FF");
        assert_eq!(device.name(), "My Watch");
        let unnamed = OPlusCloudDevice::from_json(
            serde_json::json!({ "deviceUniqueId": "02:00:00:00:00:01", "model": "OWW262" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unnamed.address(), "02:00:00:00:00:01");
        assert_eq!(unnamed.name(), "OWW262");
    }

    #[test]
    fn sdk_context_only_exposes_public_build_metadata() {
        let context = OPlusAccountSdkContext::current("install-1", "device-1");
        let keys = OPlusBuildKeys {
            business_app_key: "business",
            sdk_app_key: "sdk",
            sdk_transport_key: "transport",
            health_signing_key: "health",
        };
        let headers = context.headers(&keys, "trace");
        assert_eq!(headers["X-Biz-AppId"], BUSINESS_APP_ID);
        assert_eq!(headers["X-Sys-DUID"], "install-1");
        assert_eq!(headers["X-Device-ClientType"], "ANDROIDSDK");
        assert!(!headers.values().any(|value| value == "transport"));
        assert_eq!(context.client_context()["GUID"], "install-1");
        assert!(context.environment().contains(SDK_PACKAGE));
    }
}
