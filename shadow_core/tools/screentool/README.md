<!-- coderabbit-ai-generated:v1 -->

# Screen Reader

Read PNG, JPEG and WebP screenshots you supply. The tool masks all numeric OCR text and suppresses payment-labelled lines and their following lines. It does not store screenshots or return raw OCR, word boxes, or numeric document fields. The confidence value summarizes engine confidence across detected words, not correctness or the completeness of masking. Use non-sensitive images for testing.

Install Python 3.10 or newer. Install the repository Python dependencies with `python -m pip install -r requirements.txt` in a virtual environment. Install Tesseract separately and put it on PATH:

- Kali: `sudo apt install python3-venv tesseract-ocr`
- Termux: `pkg install python tesseract`, then install Pillow for your ABI; available wheels differ from desktop Python.
- Windows PowerShell: `choco install tesseract`, then reopen the shell to pick up PATH changes.

```sh
python -m shadow_core.tools.screentool image screen_drops/document.png --json
python -m shadow_core.tools.screentool directory ./screen_drops --json
python -m shadow_core.tools.screentool serve --port 8089
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:bbc9777b9f3567b307452e94b8fe82ae103826cf0a44b933f2229d96af909ba3 -->

Set `SHADOWCORE_SCREEN_DROPS_DIR` in the shell for the default CLI directory. Open the URL printed by `serve` on the same machine; the uploader binds only to loopback and processes uploads in memory. Transfer an image from your phone using your preferred file transfer and open it locally. Limits: 4 MiB compressed, 8 megapixels, one image frame, 32 directory entries, and 12 seconds for Tesseract per image. The local form accepts six uploads per rolling minute across all tabs. Invalid image content counts toward this limit. Review redacted text before export: OCR may misread labels.

<!-- /coderabbit-ai-generated:v1 -->

**Scanners → Screen Reader** uploads a screenshot with consent to `POST /api/shadowtools/screentool/image`. This development-only endpoint requires a workstation administrator, and the configured HEART owner for an account-bound workstation. Set `SHADOWCORE_PYTHON` to the Python executable of your virtual environment if needed. Audit records include the operation and outcome, without OCR text, paths or images. Exports are opt-in redacted JSON.

Synthetic smoke: `sh scripts/screentool_smoke.sh` or `.\scripts\screentool_smoke.ps1` from the repository root. Set `SHADOWCORE_PYTHON` to the environment containing Pillow.
