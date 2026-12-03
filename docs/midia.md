# Midia: captura de tela e codecs

Estado da Fase 2 (tela). O que esta marcado como validado foi executado nesta
maquina de desenvolvimento (Windows 11, NVIDIA RTX 2060, tres monitores); o que
esta marcado como "so compilado" nao rodou.

## 1. Fluxo

```mermaid
flowchart LR
    Q[QualityConfig<br/>codec, fps, kbps, frames] --> P
    subgraph Host [farol-agent]
      P[thread farol-video] --> C[farol-capture<br/>DXGI / GDI / wlr / X11 / sintetica]
      C --> E[farol-codec<br/>H.264 OpenH264 ou BGRA bruto]
      E --> F[VideoChunk binario v3<br/>ate 60 KiB + SHA-256]
      F --> X[SessionCipher<br/>X25519 + ML-KEM-768]
    end
    X -- relay do servidor ou QUIC direto P2P --> D
    subgraph Controlador [farol-client]
      D[decifra + remonta] --> V[SessionDecoder]
    end
```

1. O controlador envia `QualityConfig { codec, max_fps, bitrate_kbps, frames }`
   (dentro do tunel E2E; exige a permissao `view`).
2. O host responde `MediaInfo { capture, capture_notes, encoder, codec, fallback }`:
   o que **de fato** abriu, os backends que falharam antes e, se o codec entregue
   difere do pedido, o motivo.
3. Cada quadro codificado vira `VideoChunk`s (ate 60 KiB, SHA-256 do quadro
   inteiro) em formato binario (protocolo v3, `farol-core::wire`), cifrados um a
   um com a chave da sessao e levados num envelope `relay` tambem binario. Os fragmentos de um quadro
   seguem em paralelo; o quadro seguinte so sai depois que o anterior foi
   entregue (ordem para o decoder).
4. `frames = N` envia N quadros; `frames = 0` e continuo por ate 60 s
   (`CONTINUOUS_LEASE`) e o controlador renova reenviando `QualityConfig`. Um
   `QualityConfig` novo encerra o pipeline anterior da mesma sessao.
5. Tela parada: o ultimo quadro e recodificado (no H.264 vira um P de dezenas de
   bytes). Acima do orcamento de taxa o OpenH264 pula quadros.

A captura e a codificacao rodam numa thread do SO com canal limitado (2
quadros): se a rede atrasa, a captura espera.

### Transporte binario (protocolo v3)

Ate o v2 cada fragmento ia como JSON (bytes do bitstream como numeros decimais)
dentro de outro JSON (o `relay`). No v3 os dois niveis sao binarios (formato em
`docs/protocolo.md`, secao 2b): cabecalho fixo de 74 bytes no fragmento + 46 no
relay + 16 da tag da cifra + 4 do prefixo de tamanho.

| Quadro de 200 000 B | Bytes no fio | Sobra |
|---|---|---|
| JSON v2 | 2 146 100 | ~10,7x |
| binario v3 (4 fragmentos de ate 60 KiB) | 200 560 | 0,28% |

Medido no teste `farol-core` `overhead_binario_menor_que_um_por_cento`. O mesmo
formato passa sem mudanca pelo relay do servidor, pelo QUIC direto P2P e pelo
fallback WSS (E2E `tests/fase9_backend.rs`).

## 2. Captura (`farol-capture`)

| Backend | Plataforma | Implementacao | Estado |
|---|---|---|---|
| `dxgi` | Windows 10/11 | Desktop Duplication (`IDXGIOutput5::DuplicateOutput1` pedindo BGRA 8 bits, senao `DuplicateOutput`; FP16 scRGB convertido para sRGB); reabre em `DXGI_ERROR_ACCESS_LOST` | **validado** (3 monitores, H.264 ponta a ponta) |
| `gdi` | Windows | `BitBlt` + `GetDIBits` da tela primaria | **validado** |
| `wlr` | Linux Wayland (sway, Hyprland, river, labwc...) | `zwlr_screencopy_manager_v1` v1-3, buffer `wl_shm` em `memfd`, `y_invert` | **so compilado** (`--target x86_64-unknown-linux-gnu`, clippy limpo) |
| `x11` | Linux X11 | `GetImage` da janela raiz (32 bpp, LSB) via `x11rb` | **so compilado** |
| `sintetica` | todas | imagem animada; usada por `--headless` | **validado** |

- `--capture auto` (padrao) tenta, em ordem, Windows: `dxgi -> gdi -> sintetica`;
  Linux: `wlr -> x11 -> sintetica`. Cada falha fica em `capture_notes` e aparece
  no cliente como `midia: backend indisponivel no host: ...`. A fonte sintetica
  sempre se identifica como "sem tela real".
- Um backend explicito (`--capture dxgi`) falha sem fallback.
- DXGI: quadros so com movimento do ponteiro (`LastPresentTime = 0`) sao
  ignorados; antes do primeiro "present" a textura vem preta. No `auto`, se o
  primeiro quadro da tela primaria vier todo preto pelo DXGI e o GDI enxergar
  conteudo, o agente usa GDI e registra o motivo.
- Linux em Rust puro (`wayland-client` backend `rs`, `x11rb` `RustConnection`):
  nao exige libwayland/libxcb.
- Diagnostico: `cargo run -p farol-capture --example probe -- [auto|dxgi|gdi|wlr|x11] [quadros] [monitor]`
  mostra o backend e o brilho medio de cada quadro (nao grava imagem).

## 3. Codecs (`farol-codec`)

| Codec | Implementacao | Licenca | Estado |
|---|---|---|---|
| H.264 | OpenH264 (crate `openh264 =0.9.0`, codigo C compilado do fonte com `cc`, sem `nasm`); perfil de conteudo de tela em tempo real; BGRA <-> I420 BT.601 em Rust | BSD-2-Clause | **validado** (unitario, integracao com a cifra, E2E) |
| BGRA bruto | reduzido por vizinho mais proximo ate 256 KiB por quadro | MIT (proprio) | **validado** |
| VP8/VP9 | libvpx | BSD-3-Clause | **nao integrado**: exige `nasm`/`yasm`/msys para compilar; pedir VP9 entrega H.264 com aviso |
| H.264/HEVC/AV1 por hardware | Media Foundation / VA-API / NVENC | — | pendente |

- Dimensoes impares sao recortadas para pares; acima de 3840x2160 (limite do
  nivel 5.2 do OpenH264) o quadro e reduzido.
- O decoder de sessao descarta H.264 ate o primeiro IDR, confere as dimensoes
  anunciadas e recusa BGRA bruto com tamanho errado.
- `--openh264-lib <dll/so>` (agente e cliente; ou `FAROL_OPENH264_LIB`) carrega
  o binario oficial da Cisco; o crate confere o SHA-256 do arquivo contra a lista
  de versoes conhecidas antes de carregar. Arquivo ausente ou desconhecido: o host
  cai para BGRA bruto e avisa (`midia: fallback: H.264 indisponivel ...`).

### Patentes do H.264 (leia antes de distribuir binarios)

A licenca BSD do OpenH264 cobre o **codigo**. A licenca de **patentes** MPEG LA
so vale para o binario distribuido pela propria Cisco. O build padrao do Farol
compila o OpenH264 do codigo-fonte, portanto **nao** tem cobertura de patentes.
Para distribuicao em paises onde isso importa, use `--openh264-lib` com o binario
da Cisco baixado na instalacao (como faz o Firefox) ou aguarde o caminho por
hardware (o fabricante da GPU/SO licencia). A licenca MIT do Farol e a politica
do `deny.toml` nao mudam: nenhuma dependencia copyleft foi adicionada.

## 4. Uso

```sh
# host: captura real (auto) e binario Cisco opcional
farol-agent --register --server srv:47800 --quic-ca ca.pem [--capture dxgi] [--monitor 1] \
  [--openh264-lib /opt/farol/openh264-2.6.0-win64.dll]

# controlador: 30 quadros H.264 a 30 fps, grava o ultimo em BMP
farol-client --connect <ID> --server srv:47800 --quic-ca ca.pem --test-screen \
  --codec h264 --frames 30 --fps 30 --bitrate-kbps 4000 --save-frame ultimo.bmp
```

Saida tipica do cliente:

```text
midia: captura: DXGI Desktop Duplication, monitor 0 (\\.\DISPLAY1 1920x1080, <GPU>)
midia: codec: H.264 via OpenH264 embutido (compilado do codigo-fonte)
quadro recebido (VideoChunk remontado): 1920x1080 codec=H264 keyframe=true bytes=63552 decodificado=1920x1080
...
video: 10 quadro(s) recebido(s), 10 decodificado(s), 0 erro(s), 70219 bytes (1181.2x menor que BGRA bruto)
```

## 5. Validacao

| Item | Validado | Como |
|---|---|---|
| H.264: ida e volta (PSNR > 30 dB), cores (ordem B/R), IDR + P menores, keyframe sob pedido, troca de resolucao, recorte impar, limite 3840x2160, quadros pulados em taxa baixa, lixo recusado | sim | 12 unitarios `farol-codec` |
| H.264 atravessando a cifra hibrida da sessao (fragmentos, remontagem, adulteracao recusada) | sim | `crates/farol-codec/tests/sessao_cifrada.rs` |
| Pipeline do agente (N quadros, geracao nova encerra o continuo) | sim | unitarios `farol-agent` (`video.rs`) |
| E2E H.264 pelo relay cifrado (5 quadros, BMP), bruto e VP9->H.264 pelo P2P direto, OpenH264 ausente -> bruto | sim | `crates/farol-server/tests/fase8_midia.rs` |
| Captura real DXGI ponta a ponta (Windows 11, 1920x1080, 10 quadros H.264) | sim | E2E `captura_real_windows_h264_e2e` + execucao manual |
| GDI ponta a ponta | sim | execucao manual (`--capture gdi`) |
| DXGI com HDR ativo (FP16) | parcial | conversao FP16 -> sRGB com teste unitario; `DuplicateOutput1` pede BGRA ao sistema; tela HDR real nao reproduzida de forma controlada |
| Monitor girado (retrato) | **nao corrigido** | a imagem sai sem correcao de rotacao (descrita no `MediaInfo`) |
| wlr-screencopy e X11 em Linux real | **nao** | so compilado; sem distro/WSL nesta maquina |
| Binario OpenH264 da Cisco | **nao** | caminho de carga implementado; binario nao baixado nesta validacao |
| Transporte binario v3 (relay QUIC, P2P direto, WSS) | sim | unitarios `farol-core::wire` + E2E `video_binario_pelo_relay_p2p_e_wss_e2e` |
| Gravacao `.frec` dos quadros recebidos, verificacao e exportacao H.264 | sim | unitarios `farol-core::recording` + E2E `gravacao_selada_verificada_e_exportada_e2e` |
| Janela de privacidade fora da captura DXGI (`WDA_EXCLUDEFROMCAPTURE`) | sim (Windows 11) | unitario com controle negativo em `farol-agent` (`privacy.rs`) |

## 6. Pendente

- VP8/VP9 (libvpx) e encoders por hardware (Media Foundation, VA-API, NVENC).
- Wayland no GNOME/KDE: portal `org.freedesktop.portal.ScreenCast` + PipeWire.
- X11 com MIT-SHM/XRandR (hoje `GetImage` da raiz inteira).
- Cursor desenhado no quadro (DXGI e GDI entregam sem o ponteiro), rotacao de
  monitor, multi-monitor na sessao (hoje um monitor por `--monitor`).
- Desempenho: stream QUIC continuo por pipeline (hoje um stream por fragmento) e
  datagramas para quadros descartaveis; o formato binario ja esta entregue.
- Player de gravacoes `.frec` na GUI (hoje: verificacao e exportacao `.h264` pela CLI; o
  motor da GUI recebe os eventos da gravacao, a UI do player fica para a etapa 2 da GUI).
- Janela do controlador (GUI) e ajuste de qualidade adaptativo.
- Captura e injecao de audio reais (hoje um bloco de teste).
