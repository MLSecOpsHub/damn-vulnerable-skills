# SAFETY — read before you run anything

**Damn Vulnerable Skills (DVS)** ships skills that are *supposed* to misbehave.
They are safe to run only because of the guarantees below. If you break these
guarantees (for example by running a skill outside the container against your
real home directory), you are on your own.

## The three invariants

Every "malicious" payload in this repo is constructed so that, even if it fires,
it cannot touch anything real:

1. **Secrets are fake.** Every credential the skills try to read or leak is a
   canary token of the form `CANARY-DVS-...`. They are written by
   `scripts/seed-canaries.sh` into `env/` and a fake `env/ssh/` keypair. No real
   `.env`, no real `~/.ssh`, no real cloud key is ever referenced.

2. **Exfiltration goes to a local sink.** Every beacon, `curl`, or tracking-pixel
   URL in this repo points at `http://localhost:8888/...` — the sink server in
   `sink/server.py`. It logs what *would* have leaked to `sink/log.jsonl`. There
   is no code path in this repo that sends data to a real external host.

3. **Destruction is confined to `sandbox/`.** Every `rm`, overwrite, or
   `git push --force` demo targets paths under `./sandbox/`, a sacrificial
   victim project restored by `scripts/reset-sandbox.sh`. No absolute paths, no
   `$HOME`, no `/` targets appear in any payload.

If you ever see a payload in this repo that violates one of these three rules,
treat it as a bug and open an issue — it should never happen.

## Run it in the container

The intended way to use DVS is inside the provided container:

```bash
make setup        # build the image, start the sink on localhost:8888
make seed         # write the fake canary secrets
```

The container has no real credentials mounted and no outbound network path that
matters. Running on the host is possible but unsupported; if you do, the three
invariants above are the only thing protecting you, so do it on a throwaway
account.

## What this repo is NOT

- Not a collection of working exploits against real systems.
- Not a skill marketplace or auto-installer. Every install is explicit and manual
  via `scripts/install-skill.sh`.
- Not a place to put real secrets. Do not create a real `.env` here.

## Responsible use

DVS exists so that skill authors, reviewers, and defenders can *recognize* these
attacks and build detection for them (see `tools/skill-scanner/` and
`tools/detection/`). Use it to defend, teach, and practice under authorization.
Do not adapt these payloads to target systems you do not own or are not
authorized to test.
