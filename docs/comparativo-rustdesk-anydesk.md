# Comparativo: RustDesk x AnyDesk x Nosso sistema

Data: 02/12/2026
Objetivo do projeto: acesso remoto próprio, open source **MIT**, seguro, com transferência de arquivos, chat, quadro de avisos e atualização remota, em Windows 10/11 e Linux.

---

## 1. A restrição que decide a arquitetura

| Item | RustDesk | AnyDesk | Nosso sistema |
|---|---|---|---|
| Licença do cliente | **AGPL-3.0** | Proprietária | **MIT** |
| Licença do servidor | OSS AGPL (`hbbs`, `hbbr`); Pro é comercial/fechado | Só on-premises pago | **MIT** |

Consequência: **não é possível forkar o RustDesk e relicenciar como MIT.** AGPL exige que derivados continuem AGPL, inclusive o servidor usado em rede. Qualquer código copiado do RustDesk torna o projeto inteiro AGPL.

Duas saídas legítimas:
1. **Escrever do zero** em Rust, usando apenas crates MIT/Apache-2.0 (recomendado para o requisito MIT).
2. Manter o projeto AGPL e só "usar" o RustDesk — o que contraria o pedido.

Também não se copia código do AnyDesk (proprietário, engenharia reversa é ilegal).

---

## 2. Comparativo de recursos

✓ tem nativo · ~ parcial/experimental/versão paga · — não tem

| Recurso | RustDesk | AnyDesk | Alvo nosso |
|---|---|---|---|
| Windows 10/11 | ✓ | ✓ | ✓ |
| Linux X11 | ✓ | ✓ | ✓ |
| Linux Wayland | ~ experimental | ✓ | ✓ (via PipeWire portal) |
| macOS / mobile / web | ✓ | ✓ | fora do escopo inicial |
| Controle de tela e entrada | ✓ | ✓ | ✓ |
| Múltiplos monitores | ✓ | ✓ | ✓ |
| Codec de vídeo | VP8/VP9/AV1 (software), H.264/H.265 (hardware) | **DeskRT** (proprietário) | H.264 hardware + VP9/AV1 software |
| Criptografia de sessão | NaCl — E2E (X25519 + XSalsa20-Poly1305) | TLS 1.3 + RSA-2048 + AES-256 | TLS 1.3 (QUIC) + Noise, X25519, ChaCha20-Poly1305 |
| Conexão P2P / hole punching | ✓ | ✓ | ✓ |
| Relay quando P2P falha | ✓ (`hbbr`) | ✓ | ✓ |
| Autenticação por senha | ✓ (temporária + permanente) | ✓ | ✓ |
| 2FA (TOTP) | ~ só Server Pro | ✓ | ✓ nativo |
| SSO / LDAP / OIDC | ~ só Pro | ~ Ultimate | ✓ OIDC opcional |
| Lista de permissões / ACL por dispositivo | ~ Pro | ✓ | ✓ |
| Permissões por sessão (mouse, teclado, clipboard, arquivo) | ✓ | ✓ | ✓ |
| Acesso não assistido | ✓ | ✓ | ✓ |
| Transferência de arquivos | ✓ bidirecional | ✓ (File Manager) | ✓ com retomada e hash |
| Chat na sessão | ✓ (+ chamada de áudio) | ✓ texto | ✓ texto + arquivos |
| Quadro de avisos | — | — | ✓ (diferencial) |
| Wake-on-LAN | — | ✓ | ✓ |
| Impressão remota | — | ✓ | fase 2 |
| Modo privacidade (tela preta) | ~ parcial | ✓ | ✓ |
| Gravação de sessão | ✓ | ✓ | ✓ |
| Área de transferência compartilhada | ✓ | ✓ | ✓ |
| Auto-hospedagem gratuita | ✓ (servidor OSS) | — (só plano pago) | ✓ |
| Atualização remota do cliente | ✓ | ~ gerador de cliente pago | ✓ assinada (Ed25519/minisign) |
| Registro/auditoria de sessões | ~ Pro | ✓ | ✓ |
| Preço | grátis (servidor próprio) | grátis uso pessoal; planos por usuário | grátis, MIT |

---

## 3. O que "melhor e mais recente em segurança" significa na prática

O que os dois já fazem bem e devemos igualar:
- Criptografia ponta a ponta real, com troca de chaves por sessão (forward secrecy).
- Chave de identidade do dispositivo de longa duração, para o cliente reconhecer o host.
- 2FA no acesso não assistido.
- Permissões granulares e lista de dispositivos autorizados.
- Registro de conexões e transferências.

Onde dá para ir além dos dois:
1. **Protocolo moderno**: QUIC (TLS 1.3) em vez de TCP cru. RustDesk ainda usa TCP/UDP próprios; AnyDesk usa TLS 1.3 sobre protocolo próprio.
2. **Criptografia pós-quântica híbrida**: X25519 + ML-KEM-768 (Kyber) na troca de chaves. É o estado da arte em 2026 e nenhum dos dois documenta isso.
3. **Atualização assinada e verificada** com Ed25519 + manifesto versionado (padrão TUF/minisign) e rollback protection. Atualização remota é o maior vetor de ataque de qualquer acesso remoto.
4. **Senha com Argon2id**, nunca hash simples; TOTP com segredo selado em DPAPI (Windows) / Secret Service (Linux).
5. **Emparelhamento por QR/código curto com confirmação de impressão digital** da chave, evitando ataque de intermediário no primeiro contato.
6. **Sem porta aberta**: tudo sai do cliente para o servidor (NAT-friendly), relay sempre disponível.
7. **Sandbox e princípio do menor privilégio**: serviço em sessão separada, elevação só sob demanda (UAC), sem rodar como SYSTEM o tempo todo.
8. **Bloqueio de "Direct IP" sem criptografia**: o próprio FAQ do RustDesk admite que o modo de acesso por IP direto não é criptografado. No nosso, IP direto será sempre criptografado ou não existirá.

Ponto de atenção legal: H.264 tem patentes (MPEG-LA). Para MIT puro, o mais seguro é VP9/AV1 por software e H.264 apenas via hardware do sistema, sem distribuir binário de codec.

---

## 4. Arquitetura recomendada

```
[Cliente A] --QUIC/TLS1.3--> [Servidor de sinalização] <--QUIC-- [Cliente B]
      \                                                              /
       `------------- P2P direto (QUIC, hole punching) -------------'
                              ou
       `------------------ Relay (mesmo protocolo) ------------------'
```

Quatro componentes, todos MIT:

1. **`rd-core`** — protocolo, framing, criptografia, mensagens (Rust, sem GUI).
2. **`rd-server`** — sinalização (ID/rendezvous), relay, API de contas, quadro de avisos, atualização.
3. **`rd-agent`** — serviço residente no host: captura de tela, injeção de entrada, arquivos, clipboard.
4. **`rd-client`** — interface do controlador (Tauri ou egui/slint para ficar leve).

Stack:
- Rust + Tokio + Quinn (QUIC) + rustls.
- Captura: Windows Desktop Duplication API (DXGI); Linux PipeWire (portal) + XShm como fallback X11.
- Entrada: `SendInput` (Windows), `uinput`/XTEST (Linux).
- Codec: hardware via Media Foundation / VA-API; software VP9 (`libvpx`) e AV1.
- Identidade: Ed25519 por dispositivo; pareamento com QR.
- Senhas: Argon2id. 2FA: TOTP (RFC 6238).
- Atualização: manifesto assinado Ed25519, download com hash e assinatura, aplicação atômica com rollback.

---

## 5. Fases sugeridas

| Fase | Entrega | Esforço estimado (1 dev) |
|---|---|---|
| 0 | Repositório, licença MIT, CI, protocolo documentado | 3–5 dias |
| 1 | Sinalização + relay + P2P com QUIC e pareamento por chave | 2–3 semanas |
| 2 | Captura e controle de tela Windows ↔ Linux, codec VP9 | 4–6 semanas |
| 3 | Arquivos, clipboard, chat | 2–3 semanas |
| 4 | Acesso não assistido, 2FA, permissões, auditoria | 2 semanas |
| 5 | Quadro de avisos, atualização assinada, instaladores MSI/deb | 2–3 semanas |
| 6 | Wayland, multi-monitor, modo privacidade, gravação | 3–4 semanas |

MVP utilizável (fases 0–3): cerca de 2 a 3 meses de trabalho contínuo.

---

## 6. Riscos

- **Wayland**: captura e injeção de entrada são limitadas por design. Exige portal PipeWire e consentimento do usuário a cada sessão, em algumas distros.
- **Codecs**: patentes de H.264; AV1 em software ainda consome CPU em máquinas antigas.
- **NAT corporativo**: redes com proxy/firewall rígido exigem fallback para WSS na porta 443.
- **Assinatura de código**: instaladores no Windows sem certificado geram aviso do SmartScreen.
- **Manutenção de segurança**: um sistema de acesso remoto é alvo permanente; precisa de processo de auditoria e resposta a falhas.

---

## 7. Recomendação

Escrever do zero em Rust, licença MIT, reaproveitando apenas crates permissivas. O RustDesk serve como **referência de comportamento e de arquitetura**, nunca como base de código. O diferencial competitivo realista é: simplicidade de instalação, criptografia pós-quântica híbrida, atualização assinada e quadro de avisos — coisas que os dois não entregam juntas.
