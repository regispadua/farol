# Interface grafica (etapa 1)

Crate `farol-gui`, binario `farol-gui`. E um binario a parte: `farol-client`,
`farol-agent` e `farol-server` continuam iguais e funcionam sem GUI. O agente so chama
a GUI para o dialogo de aceite (ver abaixo).

## Stack

| Peca | Versao | Licenca | Papel |
|---|---|---|---|
| `egui` | 0.33 | MIT/Apache-2.0 | widgets e layout (modo imediato) |
| `egui-winit` | 0.33 | MIT/Apache-2.0 | janela e eventos (X11, Wayland, Win32) |
| `egui_glow` | 0.33 | MIT/Apache-2.0 | pintura OpenGL |
| `glutin` / `glutin-winit` | 0.32 / 0.5 | Apache-2.0 | contexto GL (WGL/EGL/GLX) |

Por que nao `eframe`: ele liga sempre o clipboard do `egui-winit` (`arboard` ->
`clipboard-win`/`error-code`, licenca **BSL-1.0**), que o `deny.toml` nao permite. O
`farol-gui` monta a janela direto com `egui-winit` + `egui_glow` sem o clipboard e passa
no `cargo deny check` sem mudar a politica.

Sem `default_fonts` (as fontes embutidas do egui trazem licencas OFL/UFL, fora da lista).
As fontes vem do sistema em tempo de execucao: Segoe UI / Consolas no Windows,
DejaVu / Liberation / Noto no Linux. Use `FAROL_GUI_FONT` e `FAROL_GUI_FONT_MONO` para
apontar outro arquivo `.ttf`. Sem nenhuma fonte, a GUI nao abre (erro claro).

## Compilar e executar

```bash
cargo build -p farol-gui --release
# cliente grafico
cargo run -p farol-gui --release
# sem argumentos: sobe o agente local em --quickstart (filho oculto) e abre o painel
cargo run -p farol-gui --release
# com o formulario preenchido
cargo run -p farol-gui --release -- --server 127.0.0.1:47800 --connect K7QX-3M2A-... --insecure --no-p2p
```

Linux: precisa de OpenGL (Mesa) e das bibliotecas de X11 ou Wayland em execucao
(`libxkbcommon`, `libwayland-client` ou `libX11`/`libXcursor`/`libXi`). Nao precisa de GTK.

Opcoes: `--data-dir` (ou `FAROL_DATA_DIR`), igual ao `farol-client`: mesma identidade e
mesma lista TOFU `known_servers`; `--openh264-lib` para o binario da Cisco.

Sem `--server`/`--connect`, o binario sobe o `farol-agent` da mesma pasta em
`--quickstart` (processo filho oculto, sem janela de console) e abre o painel do
controlador. Com `--server`/`--connect`, abre direto com o formulario preenchido.

## Cliente

- **Inicio:** servidor, ID do host, CA/nome QUIC, `--insecure` (com aviso), WSS
  (endereco, CA, nome, forcar WSS), sem P2P, codec, FPS, bitrate.
  Recentes e favoritos em `gui-recents.json` (no maximo 20 nao favoritos). Senha e
  TOTP **nunca** sao gravados e sao apagados da memoria do formulario ao conectar.
- **Senha/TOTP:** quando o host exige acesso nao assistido, aparece a tela de senha e
  codigo; recusa volta para a tela com o motivo.
- **Sessao:** quadro H.264 ou bruto decodificado em thread propria, mostrado com
  letterbox. Barra superior com caminho (P2P direto / Relay QUIC / Relay WSS), codec,
  FPS, RTT do QUIC, resolucao e host (impressao digital ao passar o mouse) e
  **Encerrar sessao**.
- **Entrada:** com o ponteiro sobre a imagem, Tab, setas e Esc vao para o host.
  - Coordenadas do mouse sao enviadas em pixels do quadro recebido. O agente converte para a tela proporcionalmente (`frame_to_screen`), o que vale para quadro reduzido e escala de DPI.
  - Teclas viajam como codigo virtual do Windows pela posicao fisica.
  - Roda do mouse: 120 por passo.
  - Teclas presas sao soltas ao perder o foco ou sair.
  - Movimentos seguidos sao agrupados.

## Aceite no host

Quando o agente roda sem `--headless`, sem `--accept-all` e sem politica de senha
(acesso nao assistido), cada pedido de sessao abre:

```text
farol-gui consent --session <id> --peer <ID> --fingerprint <fp> --permissions <lista> --timeout <s>
```

- A janela mostra o ID do solicitante, a impressao digital e as permissoes pedidas
  (`privacy`, `record` e `wake` marcadas como sensiveis), com contagem regressiva.
- Resposta em stdout: `accept`, `reject` ou `timeout`. Codigo de saida 0 so para aceite.
- Esc ou fechar a janela recusa. Enter **nao** aceita, para nao aceitar por engano.
- No agente: `--consent-ui <programa>` (padrao: `farol-gui` ao lado do executavel do
  agente) e `--consent-timeout-secs` (padrao 20, de 5 a 25, abaixo dos 30 s do servidor).
- Qualquer falha (programa ausente, sem tela, prazo) vira **recusa**. Tudo fica
  auditado como `consent_prompt` com o resultado.
- Agente como servico do Windows (sessao 0) nao tem desktop: os pedidos sao recusados.
  Para acesso sem ninguem na frente, use senha/TOTP (acesso nao assistido).

## Testes

- Unitarios: mapeamento de coordenadas e teclas, recentes, validacao do formulario,
  maquina de estados de conexao, estado do dialogo de aceite.
- `tests/offscreen.rs`: desenha inicio, sessao com quadro e entrada, fim e o dialogo
  (Esc, Enter, prazo, clique em Aceitar) sem janela nem GPU.
- `tests/sessao_e2e.rs`: motor da GUI contra servidor + agente reais (video,
  entrada na ordem, RTT, encerrar; senha errada e certa) e aceite visual no agente
  (aceitar, recusar, prazo e programa ausente).
  Em build de depuracao, `FAROL_GUI_TEST_CONSENT` simula a resposta.

## Segunda etapa da GUI (em andamento)

- [x] Motor (arol-gui::engine + state::Flow): privacidade, gravacao, chat, arquivos,
      monitores e Wake-on-LAN agora vao do motor (Command) ate o estado da GUI
      (EngineEvent) ate Flow::on_event/SessionView; testes unitarios novos cobrem os
      eventos.
- [ ] Botoes de modo privacidade e gravacao na barra da sessao (o backend ja existe).

- Botoes de privacidade e gravacao na barra da sessao (o backend ja existe).
- Player de gravacoes `.frec` com verificacao do selo.
- Tela de Wake-on-LAN (agenda `wol.json` e envio).
- Chat, arquivos e quadro de avisos na GUI.
- Clipboard: precisa de um backend com licenca permitida (o `arboard` puxa BSL-1.0).
- Multi-monitor e entrada fora do monitor principal.
- Injecao de entrada no Linux.
- Acessibilidade (accesskit) e tradução.
- Medir FPS e uso de CPU em build release.
- Juntar o codigo de rede repetido entre `farol-client` e o motor da GUI.
- Instaladores com o atalho da GUI.
