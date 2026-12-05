//! Acesso governado (Fase 4): senha Argon2id para acesso nao assistido,
//! TOTP (RFC 6238), permissoes por sessao, lista de dispositivos permitidos
//! e trilha de auditoria encadeada por SHA-256.
//!
//! Tudo aqui e puro (sem rede e sem arquivo): o agente decide onde gravar a
//! auditoria e como obter o horario. Assim as regras ficam testaveis.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};
use crate::ids::DeviceId;
use crate::protocol::Permissions;

/// Memoria do Argon2id em KiB (recomendacao OWASP: 19 MiB, t=2, p=1).
pub const ARGON2_MEMORY_KIB: u32 = 19_456;
/// Iteracoes do Argon2id.
pub const ARGON2_ITERATIONS: u32 = 2;
/// Paralelismo do Argon2id.
pub const ARGON2_PARALLELISM: u32 = 1;

/// Passo padrao do TOTP em segundos.
pub const TOTP_STEP_SECS: u64 = 30;
/// Digitos padrao do TOTP.
pub const TOTP_DIGITS: u32 = 6;
/// Janelas aceitas antes/depois do horario atual (tolerancia de relogio).
pub const TOTP_SKEW: u64 = 1;

/// Tentativas de autenticacao antes de bloquear a sessao.
pub const DEFAULT_MAX_AUTH_ATTEMPTS: u32 = 3;

fn argon2id() -> Result<Argon2<'static>> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        None,
    )
    .map_err(|e| Error::Malformed(format!("parametros argon2: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Gera o hash PHC Argon2id da senha de acesso nao assistido, com sal aleatorio.
pub fn hash_password(password: &str) -> Result<String> {
    if password.is_empty() {
        return Err(Error::Malformed("senha vazia".into()));
    }
    let mut salt_bytes = [0u8; 16];
    getrandom::fill(&mut salt_bytes).map_err(|_| Error::InvalidKey)?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| Error::Malformed(format!("sal argon2: {e}")))?;
    let hash = argon2id()?
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| Error::Malformed(format!("argon2: {e}")))?;
    Ok(hash.to_string())
}

/// Confere a senha contra um hash PHC. Aceita apenas `argon2id`.
pub fn verify_password(phc: &str, password: &str) -> Result<bool> {
    let parsed = PasswordHash::new(phc).map_err(|e| Error::Malformed(format!("hash PHC: {e}")))?;
    if parsed.algorithm != argon2::ARGON2ID_IDENT {
        return Err(Error::Malformed("hash nao e argon2id".into()));
    }
    Ok(argon2id()?
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Gera um segredo TOTP de 160 bits em base32 (sem padding), para apps autenticadores.
pub fn new_totp_secret() -> Result<String> {
    let mut seed = [0u8; 20];
    getrandom::fill(&mut seed).map_err(|_| Error::InvalidKey)?;
    Ok(data_encoding::BASE32_NOPAD.encode(&seed))
}

/// URI `otpauth://` para cadastrar o segredo em um app autenticador.
pub fn totp_uri(secret_b32: &str, account: &str) -> String {
    format!(
        "otpauth://totp/Farol:{account}?secret={secret_b32}&issuer=Farol&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECS}"
    )
}

fn decode_secret(secret_b32: &str) -> Result<Vec<u8>> {
    let cleaned: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let key = data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| Error::InvalidKey)?;
    if key.len() < 10 {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

/// HOTP (RFC 4226) com HMAC-SHA1.
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> Result<u32> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    mac.update(&counter.to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let offset = (bytes[bytes.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(bytes[offset] & 0x7f) << 24)
        | (u32::from(bytes[offset + 1]) << 16)
        | (u32::from(bytes[offset + 2]) << 8)
        | u32::from(bytes[offset + 3]);
    Ok(binary % 10u32.pow(digits))
}

/// Codigo TOTP (RFC 6238) para o segredo base32 no instante `unix_time`.
pub fn totp_code(secret_b32: &str, unix_time: u64) -> Result<String> {
    let key = decode_secret(secret_b32)?;
    let code = hotp(&key, unix_time / TOTP_STEP_SECS, TOTP_DIGITS)?;
    Ok(format!("{code:0width$}", width = TOTP_DIGITS as usize))
}

/// Confere o codigo TOTP com tolerancia de `TOTP_SKEW` janelas e comparacao
/// em tempo constante.
pub fn totp_verify(secret_b32: &str, token: &str, unix_time: u64) -> Result<bool> {
    let key = decode_secret(secret_b32)?;
    let token = token.trim();
    if token.len() != TOTP_DIGITS as usize || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let counter = unix_time / TOTP_STEP_SECS;
    let mut ok = false;
    for c in counter.saturating_sub(TOTP_SKEW)..=counter + TOTP_SKEW {
        let expected = format!(
            "{:0width$}",
            hotp(&key, c, TOTP_DIGITS)?,
            width = TOTP_DIGITS as usize
        );
        ok |= bool::from(expected.as_bytes().ct_eq(token.as_bytes()));
    }
    Ok(ok)
}

/// Acao governada por permissao dentro da sessao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Receber quadros de tela.
    View,
    /// Injetar mouse/teclado.
    Input,
    /// Area de transferencia.
    Clipboard,
    /// Transferencia de arquivos.
    Files,
    /// Chat da sessao.
    Chat,
    /// Modo privacidade no host.
    Privacy,
    /// Gravacao local da sessao pelo controlador.
    Record,
    /// Wake-on-LAN pela rede do host.
    Wake,
}

impl Permissions {
    /// Sem nenhuma permissao.
    pub const NONE: Self = Self {
        view: false,
        input: false,
        clipboard: false,
        files: false,
        chat: false,
        privacy: false,
        record: false,
        wake: false,
    };

    /// Intersecao: so o que foi pedido **e** o host concede.
    pub fn intersect(self, other: Self) -> Self {
        Self {
            view: self.view && other.view,
            input: self.input && other.input,
            clipboard: self.clipboard && other.clipboard,
            files: self.files && other.files,
            chat: self.chat && other.chat,
            privacy: self.privacy && other.privacy,
            record: self.record && other.record,
            wake: self.wake && other.wake,
        }
    }

    /// Se a acao e permitida.
    pub fn allows(self, action: Action) -> bool {
        match action {
            Action::View => self.view,
            Action::Input => self.input,
            Action::Clipboard => self.clipboard,
            Action::Files => self.files,
            Action::Chat => self.chat,
            Action::Privacy => self.privacy,
            Action::Record => self.record,
            Action::Wake => self.wake,
        }
    }

    /// Le uma lista separada por virgula (`view,input,clipboard,files,chat`,
    /// `privacy,record,wake`, `full` = interativas, `all` = todas, `none`).
    /// `full` acrescenta sem apagar o que ja foi listado (`privacy,full` vale).
    pub fn parse_list(list: &str) -> Result<Self> {
        let mut p = Self::NONE;
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match item {
                "full" => {
                    let keep = (p.privacy, p.record, p.wake);
                    p = Self::FULL;
                    (p.privacy, p.record, p.wake) = keep;
                }
                "all" => p = Self::ALL,
                "privacy" => p.privacy = true,
                "record" => p.record = true,
                "wake" => p.wake = true,
                "none" => p = Self::NONE,
                "view" => p.view = true,
                "input" => p.input = true,
                "clipboard" => p.clipboard = true,
                "files" => p.files = true,
                "chat" => p.chat = true,
                other => return Err(Error::Malformed(format!("permissao desconhecida: {other}"))),
            }
        }
        Ok(p)
    }

    /// Lista canonica (`view,input,...`; `none` se vazia), lida de volta por
    /// [`Permissions::parse_list`].
    pub fn to_list(self) -> String {
        let items: Vec<&str> = [
            (self.view, "view"),
            (self.input, "input"),
            (self.clipboard, "clipboard"),
            (self.files, "files"),
            (self.chat, "chat"),
            (self.privacy, "privacy"),
            (self.record, "record"),
            (self.wake, "wake"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        if items.is_empty() {
            "none".into()
        } else {
            items.join(",")
        }
    }
}

/// Politica de acesso do host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPolicy {
    /// Hash PHC Argon2id da senha de acesso nao assistido.
    pub password_hash: Option<String>,
    /// Segredo TOTP base32 (segundo fator).
    pub totp_secret: Option<String>,
    /// Dispositivos permitidos. Vazio = qualquer um (com autenticacao, se exigida).
    pub allowed_devices: Vec<DeviceId>,
    /// Teto de permissoes concedidas a qualquer sessao.
    pub max_permissions: Permissions,
    /// Tentativas de autenticacao antes de bloquear a sessao.
    pub max_auth_attempts: u32,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        Self {
            password_hash: None,
            totp_secret: None,
            allowed_devices: Vec::new(),
            max_permissions: Permissions::FULL,
            max_auth_attempts: DEFAULT_MAX_AUTH_ATTEMPTS,
        }
    }
}

impl AccessPolicy {
    /// Se a sessao precisa de senha e/ou TOTP antes de qualquer outra mensagem.
    pub fn requires_auth(&self) -> bool {
        self.password_hash.is_some() || self.totp_secret.is_some()
    }

    /// Se o dispositivo esta na lista de permitidos.
    pub fn device_allowed(&self, device: &DeviceId) -> bool {
        self.allowed_devices.is_empty() || self.allowed_devices.contains(device)
    }

    /// Permissoes efetivas: pedido do controlador limitado pelo teto do host.
    pub fn grant(&self, requested: Permissions) -> Permissions {
        requested.intersect(self.max_permissions)
    }

    /// Confere as credenciais. Todo fator configurado e obrigatorio.
    pub fn check_credentials(
        &self,
        password: Option<&str>,
        totp: Option<&str>,
        unix_time: u64,
    ) -> Result<()> {
        if let Some(phc) = &self.password_hash {
            let ok = match password {
                Some(pw) => verify_password(phc, pw)?,
                None => false,
            };
            if !ok {
                return Err(Error::AccessDenied("senha invalida".into()));
            }
        }
        if let Some(secret) = &self.totp_secret {
            let ok = match totp {
                Some(code) => totp_verify(secret, code, unix_time)?,
                None => false,
            };
            if !ok {
                return Err(Error::AccessDenied("codigo TOTP invalido".into()));
            }
        }
        Ok(())
    }
}

/// Resultado de uma tentativa de autenticacao na sessao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Credenciais aceitas.
    Granted,
    /// Credenciais recusadas; ainda ha tentativas.
    Denied {
        /// Motivo.
        reason: String,
        /// Tentativas restantes.
        remaining: u32,
    },
    /// Tentativas esgotadas: a sessao deve ser encerrada.
    LockedOut,
}

/// Estado de acesso de uma sessao no host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAccess {
    /// Controlador da sessao.
    pub peer: DeviceId,
    /// Permissoes efetivas.
    pub permissions: Permissions,
    /// Se ja passou pela autenticacao (ou se ela nao e exigida).
    pub authenticated: bool,
    /// Falhas acumuladas.
    pub failures: u32,
}

impl SessionAccess {
    /// Novo estado para `peer` sob `policy`.
    pub fn new(policy: &AccessPolicy, peer: DeviceId, requested: Permissions) -> Self {
        Self {
            peer,
            permissions: policy.grant(requested),
            authenticated: !policy.requires_auth(),
            failures: 0,
        }
    }

    /// Processa credenciais recebidas pelo tunel E2E.
    pub fn authenticate(
        &mut self,
        policy: &AccessPolicy,
        password: Option<&str>,
        totp: Option<&str>,
        unix_time: u64,
    ) -> AuthOutcome {
        if self.failures >= policy.max_auth_attempts {
            return AuthOutcome::LockedOut;
        }
        match policy.check_credentials(password, totp, unix_time) {
            Ok(()) => {
                self.authenticated = true;
                AuthOutcome::Granted
            }
            Err(err) => {
                self.failures += 1;
                if self.failures >= policy.max_auth_attempts {
                    AuthOutcome::LockedOut
                } else {
                    AuthOutcome::Denied {
                        reason: err.to_string(),
                        remaining: policy.max_auth_attempts - self.failures,
                    }
                }
            }
        }
    }

    /// Se a acao pode ser executada agora (autenticado e com permissao).
    pub fn permits(&self, action: Action) -> bool {
        self.authenticated && self.permissions.allows(action)
    }
}

/// Politica de bloqueio temporario por dispositivo, valida entre sessoes e
/// reinicios (impede contornar `max_auth_attempts` reconectando).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// Falhas acumuladas (em qualquer sessao) que disparam o bloqueio. 0 desliga.
    pub threshold: u32,
    /// Duracao do primeiro bloqueio (s); dobra a cada bloqueio seguinte.
    pub base_secs: u64,
    /// Teto da duracao do bloqueio (s).
    pub max_secs: u64,
    /// Sem falhas por este tempo (s), o historico do dispositivo zera.
    pub decay_secs: u64,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            threshold: 5,
            base_secs: 300,
            max_secs: 3600,
            decay_secs: 24 * 3600,
        }
    }
}

/// Historico de falhas de um dispositivo.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Falhas desde o ultimo bloqueio/sucesso.
    pub failures: u32,
    /// Bloqueios ja aplicados (base do backoff exponencial).
    pub lockouts: u32,
    /// Bloqueado ate este horario Unix (s); 0 = livre.
    pub locked_until: u64,
    /// Horario da ultima falha.
    pub last_failure: u64,
}

/// Bloqueios por dispositivo, serializaveis para persistencia em disco.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLockouts {
    /// Registro por ID de dispositivo (texto).
    pub devices: std::collections::BTreeMap<String, DeviceRecord>,
}

impl DeviceLockouts {
    /// `Some(ate)` se o dispositivo esta bloqueado agora.
    pub fn locked_until(&self, device: &DeviceId, now: u64) -> Option<u64> {
        self.devices
            .get(&device.to_string())
            .filter(|r| r.locked_until > now)
            .map(|r| r.locked_until)
    }

    /// Registra uma falha. Devolve `Some(ate)` quando esta falha dispara um bloqueio.
    pub fn record_failure(
        &mut self,
        policy: &LockoutPolicy,
        device: &DeviceId,
        now: u64,
    ) -> Option<u64> {
        if policy.threshold == 0 {
            return None;
        }
        let rec = self.devices.entry(device.to_string()).or_default();
        if rec.locked_until <= now
            && rec.last_failure > 0
            && now.saturating_sub(rec.last_failure) > policy.decay_secs
        {
            *rec = DeviceRecord::default();
        }
        rec.failures += 1;
        rec.last_failure = now;
        if rec.failures < policy.threshold {
            return None;
        }
        let factor = 1u64 << rec.lockouts.min(20);
        let duration = policy.base_secs.saturating_mul(factor).min(policy.max_secs);
        rec.locked_until = now.saturating_add(duration);
        rec.lockouts += 1;
        rec.failures = 0;
        Some(rec.locked_until)
    }

    /// Sucesso de autenticacao: zera o historico do dispositivo.
    pub fn record_success(&mut self, device: &DeviceId) {
        self.devices.remove(&device.to_string());
    }

    /// Remove registros livres e sem falhas recentes.
    pub fn prune(&mut self, policy: &LockoutPolicy, now: u64) {
        self.devices.retain(|_, r| {
            r.locked_until > now || now.saturating_sub(r.last_failure) <= policy.decay_secs
        });
    }
}

/// Evento auditavel de conexao, autenticacao ou transferencia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditEvent {
    /// Sessao aceita pelo host.
    ConnectionAccepted {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Permissoes efetivas.
        permissions: Permissions,
        /// Se exige senha/TOTP.
        requires_auth: bool,
    },
    /// Sessao recusada pelo host.
    ConnectionRejected {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Motivo.
        reason: String,
    },
    /// Autenticacao aceita.
    AuthSucceeded {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
    },
    /// Autenticacao recusada.
    AuthFailed {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Motivo.
        reason: String,
        /// Se a sessao foi bloqueada.
        locked_out: bool,
    },
    /// Acao bloqueada por falta de permissao ou de autenticacao.
    PermissionDenied {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Acao tentada.
        action: String,
    },
    /// Dispositivo bloqueado temporariamente por falhas repetidas.
    DeviceLocked {
        /// Dispositivo.
        peer: String,
        /// Bloqueado ate (Unix, s).
        until: u64,
        /// Bloqueios ja aplicados a este dispositivo.
        lockouts: u32,
    },
    /// Arquivo recebido com SHA-256 conferido.
    FileReceived {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Nome sanitizado.
        name: String,
        /// Tamanho em bytes.
        size: u64,
        /// SHA-256 em hex.
        sha256: String,
    },
    /// Oferta de arquivo recusada pelos limites do receptor.
    FileRejected {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Nome informado na oferta.
        name: String,
        /// Tamanho ofertado em bytes.
        size: u64,
        /// Motivo da recusa.
        reason: String,
    },
    /// Arquivo da pasta compartilhada do host enviado ao controlador.
    FileSent {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Nome do arquivo.
        name: String,
        /// Tamanho em bytes.
        size: u64,
        /// SHA-256 em hex.
        sha256: String,
    },
    /// Modo privacidade ligado/desligado no host (Fase 6).
    PrivacyChanged {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Estado final.
        enabled: bool,
        /// Tela local coberta (sem aparecer na captura).
        screen_hidden: bool,
        /// Entrada local bloqueada.
        input_blocked: bool,
        /// Motivo/detalhe (pedido, expirou, recusado...).
        detail: String,
    },
    /// Controlador avisou inicio/fim de gravacao local da sessao (Fase 6).
    RecordingChanged {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Gravando?
        active: bool,
    },
    /// Pedido de aceite mostrado ao usuario local do host (GUI).
    ConsentPrompt {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// Permissoes pedidas.
        permissions: Permissions,
        /// `accept`, `reject`, `timeout` ou `unavailable` (com detalhe).
        outcome: String,
    },
    /// Magic packet Wake-on-LAN pedido pelo controlador (Fase 6).
    WakeRequested {
        /// Sessao.
        session: String,
        /// Controlador.
        peer: String,
        /// MAC alvo.
        mac: String,
        /// Destino UDP.
        target: String,
        /// Enviado?
        sent: bool,
        /// Detalhe (erro ou bytes enviados).
        detail: String,
    },
}

/// Registro da trilha de auditoria, encadeado ao anterior por hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Sequencia a partir de 1.
    pub seq: u64,
    /// Horario Unix em segundos.
    pub ts: u64,
    /// Evento.
    pub event: AuditEvent,
    /// Hash (hex) do registro anterior; zeros no primeiro.
    pub prev_hash: String,
    /// SHA-256 (hex) de `seq|ts|prev_hash|evento`.
    pub hash: String,
}

/// Bytes em hex minusculo (para SHA-256 em registros de auditoria).
pub fn hex_lower(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// Hash inicial da cadeia.
pub const AUDIT_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn audit_hash(seq: u64, ts: u64, prev_hash: &str, event: &AuditEvent) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"farol-audit-v1\0");
    h.update(seq.to_be_bytes());
    h.update(ts.to_be_bytes());
    h.update(prev_hash.as_bytes());
    h.update(serde_json::to_vec(event)?);
    Ok(data_encoding::HEXLOWER.encode(&h.finalize()))
}

/// Cadeia de auditoria em memoria (o chamador persiste cada registro).
#[derive(Debug, Clone)]
pub struct AuditChain {
    next_seq: u64,
    last_hash: String,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self {
            next_seq: 1,
            last_hash: AUDIT_GENESIS.into(),
        }
    }
}

impl AuditChain {
    /// Retoma a cadeia a partir de registros existentes, verificando-os.
    pub fn resume(records: &[AuditRecord]) -> Result<Self> {
        verify_audit_chain(records)?;
        Ok(match records.last() {
            Some(last) => Self {
                next_seq: last.seq + 1,
                last_hash: last.hash.clone(),
            },
            None => Self::default(),
        })
    }

    /// Cria o proximo registro encadeado.
    pub fn append(&mut self, ts: u64, event: AuditEvent) -> Result<AuditRecord> {
        let hash = audit_hash(self.next_seq, ts, &self.last_hash, &event)?;
        let record = AuditRecord {
            seq: self.next_seq,
            ts,
            event,
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
        };
        self.next_seq += 1;
        self.last_hash = hash;
        Ok(record)
    }
}

/// Verifica sequencia e encadeamento: qualquer edicao, remocao ou reordenacao falha.
pub fn verify_audit_chain(records: &[AuditRecord]) -> Result<()> {
    let mut prev = AUDIT_GENESIS.to_string();
    for (i, r) in records.iter().enumerate() {
        if r.seq != i as u64 + 1 || r.prev_hash != prev {
            return Err(Error::Malformed(format!(
                "auditoria: cadeia quebrada em seq {}",
                r.seq
            )));
        }
        if audit_hash(r.seq, r.ts, &r.prev_hash, &r.event)? != r.hash {
            return Err(Error::Malformed(format!(
                "auditoria: hash invalido em seq {}",
                r.seq
            )));
        }
        prev = r.hash.clone();
    }
    Ok(())
}

/// Le registros JSON Lines e verifica a cadeia.
pub fn parse_audit_log(text: &str) -> Result<Vec<AuditRecord>> {
    let records = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<AuditRecord>, _>>()?;
    verify_audit_chain(&records)?;
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    fn device() -> DeviceId {
        Identity::generate().public_key().device_id()
    }

    #[test]
    fn lista_de_permissoes_ida_e_volta() {
        for p in [
            Permissions::NONE,
            Permissions::FULL,
            Permissions::ALL,
            Permissions::VIEW_ONLY,
            Permissions {
                privacy: true,
                ..Permissions::FULL
            },
        ] {
            assert_eq!(
                Permissions::parse_list(&p.to_list()).unwrap(),
                p,
                "{}",
                p.to_list()
            );
        }
        assert_eq!(Permissions::NONE.to_list(), "none");
        assert_eq!(
            Permissions::ALL.to_list(),
            "view,input,clipboard,files,chat,privacy,record,wake"
        );
    }

    #[test]
    fn argon2id_hash_e_verificacao() {
        let phc = hash_password("s3nh@-forte").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert!(verify_password(&phc, "s3nh@-forte").unwrap());
        assert!(!verify_password(&phc, "errada").unwrap());
        // sal aleatorio: hashes diferentes para a mesma senha
        assert_ne!(phc, hash_password("s3nh@-forte").unwrap());
        assert!(hash_password("").is_err());
        assert!(verify_password("nao-e-phc", "x").is_err());
    }

    #[test]
    fn argon2_recusa_algoritmo_diferente() {
        let argon2i = "$argon2i$v=19$m=16,t=2,p=1$c29tZXNhbHQ$Ru/F3PuELpXfaA6cbs4yCQ";
        assert!(verify_password(argon2i, "x").is_err());
    }

    #[test]
    fn totp_vetores_rfc6238_sha1() {
        // RFC 6238, apendice B: segredo ASCII "12345678901234567890", 8 digitos.
        let key = b"12345678901234567890";
        let cases = [
            (59u64, 94_287_082u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ];
        for (t, expected) in cases {
            assert_eq!(hotp(key, t / 30, 8).unwrap(), expected, "t={t}");
        }
        // Mesmo segredo em base32, 6 digitos = 8 digitos mod 10^6.
        let b32 = data_encoding::BASE32_NOPAD.encode(key);
        assert_eq!(totp_code(&b32, 59).unwrap(), "287082");
    }

    #[test]
    fn totp_tolerancia_e_rejeicoes() {
        let secret = new_totp_secret().unwrap();
        let now = 1_700_000_000;
        let code = totp_code(&secret, now).unwrap();
        assert!(totp_verify(&secret, &code, now).unwrap());
        assert!(totp_verify(&secret, &code, now + TOTP_STEP_SECS).unwrap());
        assert!(totp_verify(&secret, &code, now - TOTP_STEP_SECS).unwrap());
        assert!(!totp_verify(&secret, &code, now + 5 * TOTP_STEP_SECS).unwrap());
        assert!(!totp_verify(&secret, "12345", now).unwrap());
        assert!(!totp_verify(&secret, "abcdef", now).unwrap());
        assert!(totp_verify("curto", "000000", now).is_err());
        assert!(totp_uri(&secret, "host").starts_with("otpauth://totp/Farol:host?secret="));
    }

    #[test]
    fn permissoes_intersecao_e_parse() {
        let teto = Permissions::parse_list("view,chat").unwrap();
        let efetiva = Permissions::FULL.intersect(teto);
        assert!(efetiva.allows(Action::View) && efetiva.allows(Action::Chat));
        assert!(!efetiva.allows(Action::Input));
        assert!(!efetiva.allows(Action::Files));
        assert!(!efetiva.allows(Action::Clipboard));
        assert_eq!(Permissions::parse_list("full").unwrap(), Permissions::FULL);
        assert_eq!(Permissions::parse_list("none").unwrap(), Permissions::NONE);
        assert!(Permissions::parse_list("root").is_err());
    }

    #[test]
    fn allowlist_vazia_permite_todos_e_restrita_filtra() {
        let a = device();
        let b = device();
        let mut policy = AccessPolicy::default();
        assert!(policy.device_allowed(&a) && policy.device_allowed(&b));
        policy.allowed_devices = vec![a];
        assert!(policy.device_allowed(&a));
        assert!(!policy.device_allowed(&b));
    }

    #[test]
    fn sessao_exige_senha_e_totp_e_bloqueia() {
        let secret = new_totp_secret().unwrap();
        let now = 1_700_000_000;
        let policy = AccessPolicy {
            password_hash: Some(hash_password("certa").unwrap()),
            totp_secret: Some(secret.clone()),
            max_permissions: Permissions::parse_list("view,chat").unwrap(),
            ..AccessPolicy::default()
        };
        let mut s = SessionAccess::new(&policy, device(), Permissions::FULL);
        assert!(!s.authenticated);
        assert!(
            !s.permits(Action::View),
            "sem autenticacao nada e permitido"
        );

        let code = totp_code(&secret, now).unwrap();
        // senha certa sem TOTP: recusa
        assert!(matches!(
            s.authenticate(&policy, Some("certa"), None, now),
            AuthOutcome::Denied { remaining: 2, .. }
        ));
        // senha errada: recusa
        assert!(matches!(
            s.authenticate(&policy, Some("errada"), Some(&code), now),
            AuthOutcome::Denied { remaining: 1, .. }
        ));
        // correta: aceita
        assert_eq!(
            s.authenticate(&policy, Some("certa"), Some(&code), now),
            AuthOutcome::Granted
        );
        assert!(s.permits(Action::View) && s.permits(Action::Chat));
        assert!(!s.permits(Action::Files) && !s.permits(Action::Input));

        // bloqueio apos esgotar tentativas
        let mut t = SessionAccess::new(&policy, device(), Permissions::FULL);
        for _ in 0..2 {
            t.authenticate(&policy, Some("x"), None, now);
        }
        assert_eq!(
            t.authenticate(&policy, Some("x"), None, now),
            AuthOutcome::LockedOut
        );
        assert_eq!(
            t.authenticate(&policy, Some("certa"), Some(&code), now),
            AuthOutcome::LockedOut,
            "bloqueada nao aceita nem credencial certa"
        );
        assert!(!t.authenticated);
    }

    #[test]
    fn sem_politica_sessao_ja_autenticada() {
        let policy = AccessPolicy::default();
        let s = SessionAccess::new(&policy, device(), Permissions::VIEW_ONLY);
        assert!(s.authenticated);
        assert!(s.permits(Action::View));
        assert!(!s.permits(Action::Input));
    }

    #[test]
    fn bloqueio_por_dispositivo_entre_sessoes_com_backoff() {
        let policy = LockoutPolicy {
            threshold: 3,
            base_secs: 60,
            max_secs: 200,
            decay_secs: 1000,
        };
        let a = device();
        let b = device();
        let mut l = DeviceLockouts::default();
        let t = 10_000;
        // falhas em "sessoes" diferentes somam no mesmo dispositivo
        assert_eq!(l.record_failure(&policy, &a, t), None);
        assert_eq!(l.record_failure(&policy, &a, t + 1), None);
        assert_eq!(l.locked_until(&a, t + 1), None);
        assert_eq!(l.record_failure(&policy, &a, t + 2), Some(t + 2 + 60));
        assert_eq!(l.locked_until(&a, t + 3), Some(t + 62));
        assert_eq!(l.locked_until(&b, t + 3), None, "outro dispositivo livre");
        // expira
        assert_eq!(l.locked_until(&a, t + 62), None);
        // segundo bloqueio dobra; terceiro bate no teto
        for i in 0..2 {
            assert_eq!(l.record_failure(&policy, &a, t + 100 + i), None);
        }
        assert_eq!(l.record_failure(&policy, &a, t + 102), Some(t + 102 + 120));
        for i in 0..2 {
            l.record_failure(&policy, &a, t + 300 + i);
        }
        assert_eq!(l.record_failure(&policy, &a, t + 302), Some(t + 302 + 200));

        // sucesso zera o historico
        l.record_success(&a);
        assert_eq!(l.locked_until(&a, t + 303), None);
        assert_eq!(l.record_failure(&policy, &a, t + 600), None);

        // decaimento: falhas antigas nao contam
        let mut d = DeviceLockouts::default();
        d.record_failure(&policy, &b, t);
        d.record_failure(&policy, &b, t + 1);
        assert_eq!(
            d.record_failure(&policy, &b, t + 5000),
            None,
            "historico expirou"
        );

        // persistencia (JSON) preserva o bloqueio
        l.record_failure(&policy, &b, t);
        l.record_failure(&policy, &b, t);
        let until = l.record_failure(&policy, &b, t).unwrap();
        let back: DeviceLockouts =
            serde_json::from_str(&serde_json::to_string(&l).unwrap()).unwrap();
        assert_eq!(back.locked_until(&b, t + 1), Some(until));

        // threshold 0 desliga
        let off = LockoutPolicy {
            threshold: 0,
            ..policy
        };
        let mut z = DeviceLockouts::default();
        for _ in 0..10 {
            assert_eq!(z.record_failure(&off, &a, t), None);
        }
        // prune remove registros velhos e livres
        l.prune(&policy, t + 100_000);
        assert!(l.devices.is_empty());
    }

    #[test]
    fn auditoria_encadeada_detecta_adulteracao() {
        let mut chain = AuditChain::default();
        let mut records = vec![
            chain
                .append(
                    10,
                    AuditEvent::ConnectionAccepted {
                        session: "s1".into(),
                        peer: "p".into(),
                        permissions: Permissions::FULL,
                        requires_auth: true,
                    },
                )
                .unwrap(),
            chain
                .append(
                    11,
                    AuditEvent::FileReceived {
                        session: "s1".into(),
                        peer: "p".into(),
                        name: "a.bin".into(),
                        size: 3,
                        sha256: "ab".into(),
                    },
                )
                .unwrap(),
        ];
        verify_audit_chain(&records).unwrap();

        let text: String = records
            .iter()
            .map(|r| serde_json::to_string(r).unwrap() + "\n")
            .collect();
        assert_eq!(parse_audit_log(&text).unwrap(), records);

        let mut resumed = AuditChain::resume(&records).unwrap();
        let third = resumed
            .append(
                12,
                AuditEvent::AuthSucceeded {
                    session: "s1".into(),
                    peer: "p".into(),
                },
            )
            .unwrap();
        assert_eq!(third.seq, 3);
        assert_eq!(third.prev_hash, records[1].hash);

        // adulteracao de conteudo
        let mut tampered = records.clone();
        if let AuditEvent::FileReceived { size, .. } = &mut tampered[1].event {
            *size = 999;
        }
        assert!(verify_audit_chain(&tampered).is_err());
        // remocao do primeiro registro
        assert!(verify_audit_chain(&records[1..]).is_err());
        // reordenacao
        records.swap(0, 1);
        assert!(verify_audit_chain(&records).is_err());
    }
}
