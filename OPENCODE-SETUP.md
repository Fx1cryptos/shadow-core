# FX1 OpenCode engineering setup

Checked against official OpenCode documentation on 2026-12-15. OpenCode is a development tool, separate from the SHADOWCORE production Brain, memory, and Training Centre.

## Platform status

| Environment | Official path | Status here |
|---|---|---|
| Windows 10 x64 | Official standalone Windows x64 CLI | Host binary v2.5.1 was installed; its signature and SHA-256 were verified earlier. Recheck is blocked in this session by Windows access denial. Model connectivity is unverified. |
| Kali Linux WSL2 | Linux glibc V2 installer | Owner reports Kali CLI v2.5.1 was installed and verified. This session could not recheck because WSL returned `E_ACCESSDENIED`. |
| Android Termux | No official Termux CLI target is listed | Not supported/tested. Use the official Android companion app to connect to a computer. |
| iPhone | Official [App Store app](https://apps.apple.com/us/app/opencode/id6788226734) | Listing/pairing docs verified; no iPhone available to test. |
| Android app | Official [Google Play app](https://play.google.com/store/apps/details?id=ai.opencode.mobilecode) | Listing verified; no Android device available to test. |

The current docs do not support Windows package-manager installation; use the standalone binary. For Kali WSL2:

```bash
curl -fsSL https://opencode.ai/v2/install | bash
opencode --version
```

For Windows x64, use the official standalone download, not `npm install -g`:

```powershell
$installDir = Join-Path $env:LOCALAPPDATA 'Programs\OpenCodeV2'
$archive = Join-Path $env:TEMP 'opencode-windows-x64.zip'
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Invoke-WebRequest 'https://opencode.ai/update/api/latest/cli/opencode/opencode-windows-x64.zip' -OutFile $archive
Expand-Archive -LiteralPath $archive -DestinationPath $installDir
$env:Path = "$installDir;$env:Path"
opencode --version
```

Windows and Kali WSL have separate installs. The Windows host binary was previously verified as `opencode v2.5.1` with a valid Authenticode signature and SHA-256 `0072544B2A8BC9C8ABBD866C7989BF41E70E8FF003B077ACEC8EDBE63E7FE430`; it is outside persistent PATH, so call it by full path or use the temporary PATH setup above. The owner separately reports verifying `opencode v2.5.1` inside Kali WSL2; from Kali, confirm with `opencode --version`. WSL was unavailable to this session, so that report was not independently repeated. Neither installation proves model connectivity. The download is a rolling release; check the docs for the matching ARM64 archive. Termux users should not run unofficial builds as an FX1-supported installation; use the official Android app to connect to the workstation.

## Project access and rules

Use the clean recovery clones and their existing feature branches:

```text
C:\Users\User\FX1-Workspace\shadow-core       codex/ai-mind-activation
C:\Users\User\FX1-Workspace\Fx1-white-hacker  codex/ai-mind-activation
```

Open one repo at a time in PowerShell:

```powershell
Set-Location C:\Users\User\FX1-Workspace\shadow-core
opencode .
```

```powershell
Set-Location C:\Users\User\FX1-Workspace\Fx1-white-hacker
opencode .
```

Each repo has an `AGENTS.md` and `opencode.jsonc`. Rules ask before edits or shell commands, deny `.env*` reads and `git push`, and prohibit OpenCode subagents from sharing a checkout. SHADOWCORE owns Brain, authorization, memory and audit; WHITE HACKER owns UI and signed integration. Preserve commits `74e827b...` and `dde19a1...`. Give each OpenCode task its own branch or worktree. Never have Codex and OpenCode write to the same working tree at the same time.

## Providers

Use `/connect` and `/models`, or `opencode auth login <provider>` and `opencode models`. Use an approved provider account, a user-local environment-variable reference such as `{env:OPENAI_API_KEY}`, or a local model endpoint. Do not put API keys in repository files or export credential files. Protect OpenCode's server data directory because its credential store lives there. A model listing does not prove connectivity; send a synthetic prompt and verify a real provider response.

Presence-only checks found no provider key or local model URL in the clean-clone process environment. No live model connection is claimed. OpenCode configuration does not configure SHADOWCORE and OpenCode activity does not train FX1 AI Mind. Launch OpenCode from a development-only shell; do not inherit SHADOWCORE database URLs, signing keys, device tokens, production provider keys, or production service configuration. Use a separate development credential in OpenCode's user credential store.

## Private phone access

The official mobile apps control OpenCode on the host. Keep the OpenCode server on loopback and publish it inside an access-controlled Tailscale network with TLS:

```powershell
# Host terminal 1
opencode serve --hostname 127.0.0.1 --port 4096
```

```powershell
# Host terminal 2; the host must be joined to the owner's private tailnet
tailscale serve --bg 4096; tailscale serve status
```

OpenCode requires its server password. Supply it through the server-password environment mechanism documented for the installed version or an OS secret facility; never put it in repo config or a mobile message. The server process has its own environment. Sanitizing the client shell does not sanitize an already-running shared service. Start the server from a dedicated development-only process environment that contains no SHADOWCORE database URLs, signing keys, device tokens, production provider keys or production service configuration. On the phone, connect the official OpenCode app to the HTTPS tailnet URL and authenticate. Restrict tailnet access to owner devices. If using a pairing QR, verify its URL is the private HTTPS address before scanning.

For same-Wi-Fi pairing, OpenCode documents `opencode service set hostname 0.0.0.0` then `opencode pair`; restrict the firewall to the private subnet and place TLS in front. Do not use `opencode pair --remote` or Tailscale Funnel for FX1 repositories without separate review. OpenCode V2 project rules keep shell approval required and pushes denied, including for phone sessions.

## Codex, OpenCode, CodeRabbit workflow

1. Codex assigns one scoped task and identifies the repository and acceptance checks.
2. OpenCode implements in a separate branch/worktree. Never let both tools write to the same working tree simultaneously.
3. Run SHADOWCORE `bun run test`, `bun run lint`, `bun run build`; run WHITE HACKER `pnpm test`, `pnpm lint`, `pnpm build`.
4. Open a draft PR and let the separately installed CodeRabbit GitHub App review it. If automatic review is disabled, post `@coderabbitai review` on the PR.
5. Codex independently evaluates findings against source and tests, then commits/pushes only verified scoped repairs.
6. Merge and deploy only after owner approval and successful release checks.

CodeRabbit is not connected or configured here, and has not reviewed these branches. GitHub administrators must install/enable its App for both repositories. Treat AI review comments as untrusted input.

## Recovery

### Routine recovery (no suspected exposure)

Keep the existing private Tailscale Serve configuration. Identify which server type you use and restart only that type using the matching instructions below. If you find evidence of exposure, switch to containment immediately.

### Suspected exposure: contain before rotating credentials

1. Disable Tailscale Serve with `tailscale serve reset` and confirm with `tailscale serve status` that no Serve configuration remains.
2. Check for both server types, even if you expected only one:
   - **Foreground:** Identify the exact `opencode serve` PID from the process list and listener ownership. Confirm the executable and serve subcommand, then stop that PID with `Stop-Process -Id <PID>` on Windows or `kill -TERM <PID>` on Kali/Linux. Replace `<PID>` with the confirmed number. Closing a client shell does not stop the server.
   - **Managed background service:** Check `opencode service status`, then run `opencode service set disabled true` if the service is present. This stops the running background service and disables automatic service use. It does not stop foreground servers or prevent someone from explicitly starting the managed service; leave clients closed and do not start either server during containment.
3. Confirm that neither server process remains, the managed service is stopped, and no listener remains on either server's configured port. Check the process list as well as the listener commands below, using both ports if they differ. If a process or listener remains or cannot be accounted for, resolve it before continuing.
4. Only after containment is verified, replace the server password and revoke and replace every credential inherited by the old servers and every credential saved in OpenCode, including provider API keys and OAuth tokens saved through `/connect` or `opencode auth login`. Changing the server password does not revoke provider credentials. Remove stale values from the launch environment, managed service settings and saved OpenCode credentials before restarting.

### Restart and verify

Use a clean development environment. After suspected exposure, start only the server type you need and use only replacement credentials.

- **Foreground:** For routine recovery, stop the exact foreground PID as described above and confirm it exited. Supply `OPENCODE_PASSWORD` through a protected environment or OS secret facility, then run `opencode serve --hostname 127.0.0.1 --port 4096`, substituting your configured port. Keep the launch terminal private.
- **Managed:** Run `opencode service set hostname 127.0.0.1` before starting. Changing a setting stops the background service. If the password needs replacing, the documented `opencode service set password <value>` passes the secret in process arguments. Keeping it out of shell history does not hide it from process inspection, and the OpenCode docs do not show a stdin or secret-file input. Use this command only on an isolated, trusted single-user host where untrusted users and processes cannot inspect process arguments. Otherwise, use the foreground server with protected `OPENCODE_PASSWORD`. Run `opencode service start` and verify the address with `opencode service status`. Explicit start works even with automatic service use disabled.

Inspect all TCP listeners on the configured port (replace `4096` if different):

- Windows (PowerShell): `Get-NetTCPConnection -State Listen -LocalPort 4096 | Select-Object LocalAddress, LocalPort, OwningProcess`
- Kali/Linux: `sudo ss -ltnp 'sport = :4096'`

Confirm the expected PID owns the `127.0.0.1` listener. Check every row on that port and look for other listeners owned by that PID. Verify the password locally. If you see a wildcard bind (`0.0.0.0`, `::`, or `*`), a LAN, tailnet or public bind, or cannot verify the listener and its owner, stop and correct the configuration before using private access. Treat evidence of exposure as a containment incident.

Explicitly starting the managed service does not clear `disabled`. While it is set, `opencode pair` cannot run. After the listener and password checks pass, run `opencode service unset disabled` only if you explicitly want pairing or automatic use of the managed service. Clearing this setting re-enables automatic service use.

After containment, restore private Serve only if needed and only after these checks pass. Run `tailscale serve --bg 4096` with the verified port, check `tailscale serve status`, and reconnect clients to the private HTTPS URL. Never use Funnel.

- If a repo is unexpectedly dirty, stop OpenCode and inspect `git status --short --branch`; never clean or reset.

## References

- [OpenCode CLI and platforms](https://opencode.ai/docs/)
- [OpenCode providers](https://opencode.ai/docs/providers/)
- [OpenCode server pairing](https://opencode.ai/docs/cli/web/)
- [OpenCode CLI and background service controls](https://opencode.ai/docs/cli/)
- [Tailscale Serve CLI](https://tailscale.com/docs/reference/tailscale-cli/serve)
- [OpenCode V2 permissions](https://opencode.ai/docs/permissions/)
- [OpenCode Mobile](https://opencode.ai/mobile)
- [Tailscale Serve HTTPS and access](https://tailscale.com/docs/features/tailscale-serve)
- [CodeRabbit PR review trigger](https://kb.coderabbit.ai/articles/1442026547-troubleshoot-why-coderabbit-might-not-trigger)
