<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=rect&color=0:070a11,50:059669,100:0284c7&height=140&text=AegisLLM&fontSize=46&fontColor=ffffff&fontAlign=50&fontAlignY=50" />
</p>

<p align="center">
  <b>Enterprise AI Security Gateway &amp; Runtime Guardrail Proxy (OWASP Top 10 for LLMs).</b><br>
  Drop-in OpenAI/Ollama Proxy · DLP (AWS Keys, JWT, CPF/CNPJ) · Prompt Injection (2 Camadas) · Tool Guard · SSE · SIEM Telemetry.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/vers%C3%A3o-1.0.0-059669?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-Async%20Proxy-009688?style=flat-square&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/OWASP-LLM%20Top%2010-ff2e63?style=flat-square" />
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-0284c7?style=flat-square" />
</p>

<p align="center">
  <img src="docs/demo.gif" width="840" alt="Demonstração ao vivo do AegisLLM bloqueando Prompt Injection, mascarando DLP e bloqueando Tool Call externa" /><br>
  <sub>Execução ao vivo: <code>attack_demo.py</code> disparando 4 cenários OWASP LLM contra o gateway + Dashboard SecOps (<a href="docs/demo.mp4">MP4 720p</a>)</sub>
</p>

---

## 🎯 Problema Corporativo Resolvido

Aplicações com LLMs e Agentes autônomos conectados a bancos RAG e APIs internas ficam expostas ao **OWASP Top 10 for LLMs**: Prompt Injection direto/indireto (**LLM01**), vazamento de PII e credenciais nas respostas (**LLM02**), Excessive Agency em `tool_calls` (**LLM06**) e vazamento de System Prompt (**LLM07**).

O **AegisLLM** atua como um **proxy reverso transparente** compatível com `/v1/chat/completions` (OpenAI / Ollama): basta apontar a `BASE_URL` da aplicação para o AegisLLM para ganhar proteção bidirecional em tempo real (< 1ms na Camada 1), políticas em YAML (`BLOCK` / `REDACT` / `AUDIT`) e telemetria JSON pronta para SIEM.

---

## 🏗️ Arquitetura

```mermaid
flowchart LR
  App["App / Agente RAG<br/>(OPENAI_BASE_URL -> AegisLLM)"] --> Req["Inbound Guard<br/>Normalizer + Injection L1/L2 + DLP"]
  Req -- "BLOCK (HTTP 403 + INC-ID)" --> SIEM["SIEM JSON Logs + /dashboard"]
  Req -- "ALLOW / REDACT" --> CB["Circuit Breaker + httpx Pool"]
  CB --> LLM["Upstream LLM<br/>(OpenAI / Ollama / Mock)"]
  LLM --> Resp["Outbound Guard<br/>DLP (JSON & SSE Sliding-Window) + Tool Guard"]
  Resp --> SIEM
  Resp --> App
```

---

## 📊 Dashboard SecOps em Tempo Real (`/dashboard`)

<p align="center">
  <img src="docs/dashboard-preview.png" width="840" alt="AegisLLM Live SecOps Dashboard" />
</p>

---

## ✨ Recursos Principais

- **Drop-in Proxy OpenAI / Ollama**: endpoint `/v1/chat/completions` com suporte a respostas JSON e **streaming SSE (`stream: true`)** com *sliding-window buffer* para mascarar segredos quebrados entre chunks.
- **Camada 1 Determinística (< 1ms)**:
  - **DLP com validação matemática**: CPF e CNPJ validados pelo algoritmo módulo 11 (evita falsos positivos em IDs numéricos), AWS Access Keys (`AKIA...`), JWTs, API/Bearer tokens e Private Keys PEM.
  - **Prompt Injection & System Prompt Leakage**: assinaturas bilíngues (EN/PT) com normalização Unicode NFKC + remoção de *zero-width characters*.
  - **Tool-Call Guard (LLM06)**: allowlist de ferramentas, validação de domínios permitidos em `send_email` e bloqueio de comandos SQL destrutivos em `execute_query`.
- **Camada 2 Semântica (100% Offline)**: classificador TF-IDF / Cosine Similarity local para detectar *Indirect Prompt Injection* embutido em documentos RAG.
- **Resiliência & Observabilidade**: Circuit Breaker assíncrono (`CLOSED` / `OPEN` / `HALF_OPEN`), retries com *exponential backoff*, logs JSON SIEM-ready (apenas payloads sanitizados), `/dashboard` web e CLI `aegis-llm watch` (Rich Live).

---

## 🚀 Execução Rápida

### 1. Laboratório 100% Offline com Docker Compose (sem chave de API)
```bash
git clone https://github.com/FonsecR/aegis-llm.git
cd aegis-llm
docker compose up -d --build

# Disparar automaticamente os 4 cenários OWASP LLM
python lab/attack_demo.py

# Abrir o dashboard ao vivo no navegador:
# http://127.0.0.1:8000/dashboard
```

### 2. Instalação Local (venv)
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .\.venv\Scripts\activate
pip install .

# Validar política YAML
aegis-llm check-policy policies/default.yaml

# Subir proxy apontando para Ollama local ou OpenAI
aegis-llm serve --upstream http://127.0.0.1:11434 --port 8000

# Monitorar bloqueios em tempo real no terminal
aegis-llm watch --url http://127.0.0.1:8000
```

---

## ✅ Testes Automatizados

```bash
pip install -e ".[dev]"
pytest -v
```

## ⚠️ Aviso

Ferramenta defensiva de **AI Security / Runtime Guardrails** projetada para proteger aplicações corporativas e ambientes autorizados com LLMs.

---

<p align="center">Feito por <a href="https://github.com/FonsecR">Renato Fonseca</a> · AI Security &amp; AppSec</p>
