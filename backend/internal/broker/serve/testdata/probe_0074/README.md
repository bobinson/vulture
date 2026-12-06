# Loaded-window probe fixtures (feature 0074, T0.5)

These files are TEST fixtures only: no runtime code reads them, so removing
one does not disable anything. What the probe actually does is fixed in code
(`probe.go`):

- (0110) every provider is asked, with one request shape each, under the
  configured base URL: `GET {base}/models` for OpenAI-style servers (a LOCAL
  OpenAI-compatible server is first asked LM Studio's `GET /api/v0/models` at
  its root; a remote or cloud host never is), `GET {base}/v1/models/{id}` for
  Anthropic, `GET {base}/models/{id}` for Gemini. Ollama (`POST /api/show`) is
  still never asked;
- the first field present wins: `loaded_context_length`, `max_model_len`,
  `context_length`, `max_input_tokens`, `inputTokenLimit`. LM Studio's
  `max_context_length` and llama.cpp's `n_ctx` are never read (W3);
- a redirect is never followed, and a window above
  `modelmeta.MaxMeasuredWindow` (2^24) is no value; a 401/403, a listing over
  16 MiB, or a published limit that does not lower a window that overflowed
  ends the probing.

There is no runtime switch: the off-switch is a code revert.

| file | origin | what it pins |
|---|---|---|
| `lmstudio_api_v0_models.json` | **captured** — `GET /api/v0/models` against a local LM Studio | `loaded_context_length` is the loaded window; a model in state `not-loaded` carries only `max_context_length`, which must yield **no** value (AC4, W3) |
| `openai_v1_models.json` | **captured** — `GET /v1/models` against the same server (plain OpenAI shape) | neither window field exists, so the probe yields nothing |
| `synthetic_lmstudio_loaded_below_guess.json` | synthetic, LM Studio shape | a loaded window (8192) below the registry guess (128000) lowers the window and logs `llm_window_lowered_by_probe` (AC41) |
| `synthetic_ollama_api_show.json` | synthetic — **no Ollama capture exists** | Ollama must not be probed (`POST /api/show` never called) |
| `synthetic_vllm_v1_models.json` | synthetic, vLLM shape | `max_model_len` is read (8192 lowers the 128000 guess) |
| `captured_strata_v1_models.json` | **captured** (0110) — `GET /v1/models` against strata, a llama-swap style server on the LAN, which has no `/api/v0/models` | `max_model_len` 262144 is read for `openai/<id>`; `max_context_length` and `meta.n_ctx` are present but not what is read |

Scrubbing (R51): the captures were checked for hostnames, local paths and model
file paths before commit; none were present, so the bodies are verbatim. Model
ids are public model names. The strata capture was checked the same way. The
cloud bodies in `probe_providers_0110_test.go` (OpenRouter, Anthropic, Gemini,
OpenAI) are synthetic, shaped from each provider's published API reference;
they were not captured live. Supporting Ollama means adding code for its request
shape, a real capture, and flipping its "not probed" case.
