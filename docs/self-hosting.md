# Running the scan service yourself

The hosted service is the supported way to use Sentrook. The scan service is open source and you can run it, but
**self-hosting is not supported yet**: the plugins connect only to the hosted service, and what follows is best
effort with no guarantees. We may add support later and cannot say when.

If you only want to try Sentrook, use the quick start for [OpenClaw](openclaw/quick-start.md) or
[Hermes](hermes/quick-start.md).

## What you can do today

Build and run the scan service from the repository's `Dockerfile`:

```bash
docker build -t sentrook .
docker run --rm -p 8080:8080 -e SENTROOK_SCAN_AUTH_MODE=open sentrook
```

It serves `POST /scan`, `GET /healthz` and `GET /metrics` on port 8080. Started like this it has no AI model and no
reputation library, so it decides on its fixed rules only and marks every scan as having run without some checks.

It is configured through `SENTROOK_*` environment variables. The main ones:

| Variable | Default | What it sets |
| --- | --- | --- |
| `SENTROOK_ENV` | `development` | `production` requires sign-in and a state key, and logs metadata only |
| `SENTROOK_SCAN_AUTH_MODE` | `oidc` when an issuer is set | `oidc` checks a bearer token on every scan. `open` needs none; refused in production |
| `SENTROOK_OIDC_ISSUER`, `SENTROOK_OIDC_AUDIENCE` | unset | The identity service whose tokens the scan service accepts |
| `SENTROOK_STATE_KEY` | random in development | Signs the state the service hands back between scans. Required in production |
| `SENTROOK_JEV_API_KEY` | unset | Key for the AI model. Unset: no model call is made |
| `SENTROOK_JEV_BASE_URL`, `SENTROOK_JEV_MODEL` | `https://openrouter.ai`, `typesafe/jev-1.13` | Where the model is called and which one |
| `SENTROOK_JEV_ROUTE` | `primary` | `secondary` or a fallback mode sends model calls to your own endpoint |
| `SENTROOK_JEV_SECONDARY_BASE_URL`, `SENTROOK_JEV_SECONDARY_MODEL` | unset | An OpenAI-compatible endpoint, such as a local vLLM or llama.cpp server |
| `SENTROOK_FREE_MODEL_SCANS_PER_DAY` | `300` | Scans with the model per signed-in user per UTC day. `0`: no limit |
| `SENTROOK_ORACLE_URL`, `SENTROOK_ORACLE_API_KEY` | unset | The reputation service to ask. Unset: no reputation check |
| `SENTROOK_SCAN_PORT` | `8080` | The port |

`sentrook/sentrook/serve/config.py` lists every variable. A secret can also be read from a file: add `_FILE` to
its name.

## What is missing

- **The plugins accept only the hosted service.** They refuse a scan, sign-in or reputation address that is not
  `https` on `firstdataunion.org`. There is no supported way to point an installed plugin at your own scan service.
- **Sign-in.** The plugins get their tokens from FIDU's identity service. Your own scan service would need an
  identity provider of your own, set up to issue matching tokens.
- **The reputation library.** The library of known services, packages and addresses that the hosted service uses
  is not published, so a self-hosted scan service runs without it.
- **The AI model.** The questions are written for the hosted model. Another model through your own endpoint will
  answer, but we have not measured how well.

## If you want this

Open an [issue](https://github.com/FirstDataUnion/Sentrook/issues) and say what you would run and why. It helps us
decide whether and when to support it.
