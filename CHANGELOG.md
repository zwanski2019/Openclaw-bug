# Changelog

Dates are commit dates. There are no tagged releases yet.

## Unreleased

### Added

- README in the house layout with a real scope-gate demo, CONTRIBUTING, SECURITY, issue forms, PR template, CI and `.gitignore`.
- `examples/safety_demo.py`: runs the scope gate and dedup fingerprint on `scopes/example.yaml`.

### Fixed

- `requirements.txt` pins `click<8.2`; with click 8.2+, typer 0.13 crashed on `python -m openclaw --help`.
- README CLI examples use the `backend` Compose service (there is no `openclaw` service).

## 2026-04-25

### Fixed

- Five bugs: database path, nuclei arguments, `httpx_list` scope check, a misleading comment.

## 2026-04-21

### Changed

- Split into backend (FastAPI, Railway-ready) and frontend (Streamlit) deploy targets.
- Removed the `VOLUME` directive from both Dockerfiles.

### Fixed

- pytest dependency conflict; pip dependency bumps (Dependabot).

## 2026-04-20

### Added

- OpenClaw v2: scope gate, rate limiter, candidate dedup, AI/LLM probe, GitHub secrets recon, favicon hash pivot, Interactsh bridge, continuous recon, multi-stage Dockerfile, 57-test suite.
- Mend (WhiteSource) configuration.
