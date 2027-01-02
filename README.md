<!-- coderabbit-ai-generated:v1 -->

# SHADOWCORE

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:84937d9cbf031b8ca67bbab0b3da35f719513a5824d654d198c7f99f3aa63d88 -->

The workstation app uses Node.js, Express and React. Run `bun install --frozen-lockfile` and `bun run dev` from this checkout.

[Security Tools Centre](TOOLS.md) reviews offline severity summaries in Scanners.

<!-- /coderabbit-ai-generated:v1 -->

**Scanners** contains Assessments, [EmailOSINT](docs/emailosint.md), [WiFi Tools](shadow_core/tools/wifitool/README.md) and [Screen Reader](shadow_core/tools/screentool/README.md). WiFi Tools imports local inventory JSON. Screen Reader processes a screenshot you select and masks numeric OCR text. The Python CLIs also run independently of the workstation UI.

From the repository root, run the synthetic smoke checks:

- Linux or Termux: `sh scripts/wifitool_smoke.sh` and `sh scripts/screentool_smoke.sh`.
- Windows: `.\scripts\wifitool_smoke.ps1` and `.\scripts\screentool_smoke.ps1`.

Neither smoke check scans a real network or reads a real document. See the tool guides for dependencies and platform limits.
