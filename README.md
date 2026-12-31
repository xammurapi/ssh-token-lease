# ssh-token-lease — Hardware SSH Key on Windows (PKCS#11 / Rutoken) with Time-Boxed Agent Sessions

**[English](README.md)** | **[Русский](README.ru.md)**

> **Full write-up (RU):** [Hardware SSH key for an AI agent: time-boxed access lease via Rutoken on Windows](https://laecon.net/publications/ssh-token-lease/)

Step-by-step setup and zero-daemon PowerShell scripts for using a hardware-backed **ECDSA P-384** SSH key on **Rutoken ECP** (and potentially other PKCS#11 tokens) with **Win32-OpenSSH** on Windows 10/11 — designed for both humans and autonomous CLI/LLM coding agents (`ssh`, `git`).

---

## What This Is & Why It Exists

File-based SSH keys (`~/.ssh/id_ed25519`) clash badly with local AI coding agents (CLI/IDE agents, autonomous tool runners) and modern workstation threats:
- If the private key sits on disk unencrypted (or stays unlocked indefinitely in `ssh-agent`), any process running under your Windows account — a compromised dependency, an info-stealer, or a prompt-injected LLM agent — can **silently exfiltrate the key file** and access your servers indefinitely from another machine.
- Conversely, requiring a manual passphrase or hardware touch on every single command breaks autonomous agent workflows that execute dozens of `ssh`/`git` calls per task.

**This approach shifts SSH access from "secret file on disk" to a hardware key with a time-boxed capability window:**
1. **The private key never exists as a file.** It is generated inside the token's secure crypto processor (`never extractable, sensitive`) and can never be exported.
2. **Controlled access window.** You run `rutoken-start.cmd` once, enter your PIN (hidden), and open a **3-hour** session during which `ssh`, `git`, and local agents work non-interactively.
3. **Instant, verifiable kill-switch.** Revoke access immediately via software (`rutoken-stop.cmd`) or hardware (unplug the USB token). With the token unplugged, signing an SSH session is physically impossible — ideal before letting an agent inspect untrusted repositories, logs, or web content (prompt-injection hygiene).
4. **No third-party SSH daemons.** Uses Windows' built-in `ssh.exe` (Win32-OpenSSH) directly, bypassing long-standing PKCS#11 bugs in Windows `ssh-agent`.

---

## Why ECDSA P-384 (`secp384r1`) — Rationale for Late 2026

Choosing `ECDSA P-384` here is a deliberate engineering optimum at the intersection of cryptography, smart-card hardware, OpenSSH support, and late-2026 regulatory guidance:

1. **Aligned with the December 2026 NSA / CISA / NIST guidance (~192-bit classical margin).**
   Following December 2026 disclosures from frontier AI labs (Anthropic and OpenAI) regarding mathematical weaknesses in conventional public-key primitives, joint **NSA / CISA / NIST** advisories flagged DSA, deprecated DH groups, pairing-based ECC, and **prime-field elliptic curves smaller than 384 bits — explicitly including `P-256` and `Ed25519`** — for accelerated phase-out, while designating **`P-384` (`secp384r1`) and `P-521`** as approved interim stopgaps until post-quantum signatures (`ML-DSA`) are widely deployed. NIST P-384 provides ~192-bit classical security ($O(2^{192})$ via Pollard's $\rho$) while keeping keys compact and on-card signing fast (tens of milliseconds).
2. **Software ECDSA nonce ($k$) risk is mitigated in hardware.**
   The main historical argument against software ECDSA compared to Ed25519 is catastrophic key recovery from a weak or repeated nonce $k$. Here, signing happens **inside the token's protected crypto chip** using its hardware RNG; the host OS only sends the digest and never sees either the private key or $k$.
3. **Why not alternative algorithms in the `Rutoken ECP + PKCS#11 + Win32-OpenSSH` stack:**
   - **Not Ed25519 / P-256:** beyond the December 2026 NSA/NIST accelerated deprecation of 256-bit curves, standard Rutoken ECP firmware implements GOST, RSA, and NIST ECDSA — not `CKM_EDDSA` — and PKCS#11 Ed25519 support in Win32-OpenSSH is limited. `ECDSA P-384` over PKCS#11 (`ecdsa-sha2-nistp384`) works reliably end to end.
   - **Not RSA:** `RSA-2048` (~112-bit security) is deprecated/approaching end of life, while `RSA-4096` is noticeably slow on smart cards (both keygen and repeated `ssh`/`git` calls) and unsupported by some firmware revisions.
   - **Not GOST R 34.10-2012:** Vanilla OpenSSH clients and servers do not support GOST without custom forks on both sides.
   - **Not FIDO2 (`sk-*`):** FIDO2 is great for interactive human logins (physical touch per operation), but incompatible with unattended 3-hour agent sessions; standard Rutoken ECP is also not a FIDO2 device.
4. **Post-quantum cryptography (PQC) perspective in late 2026:**
   - Separate **key exchange (KEX)** from **authentication signatures**. *Harvest Now, Decrypt Later (HNDL)* attacks target **KEX only**, and modern OpenSSH (9.9+/10.x) already mitigates this by default using hybrid post-quantum KEX (`mlkem768x25519-sha256`), where `ML-KEM-768` protects the exchange independently of `X25519` and your SSH identity key type.
   - Authentication signatures cannot be forged retroactively, and NIST post-quantum signatures (`ML-DSA` / FIPS 204) do not yet have broad end-to-end support across `OpenSSH + hardware PKCS#11 tokens`.
   - **Bottom line:** as of late 2026, **hardware `ECDSA P-384` + modern OpenSSH with PQC KEX** is the strongest practical bridge: it avoids the newly flagged 256-bit curves (`P-256`/`Ed25519`), eliminates workstation key theft by AI agents/stealers, and protects traffic against HNDL until `ML-DSA` arrives on hardware tokens.

---

## Architecture, Threat Model & Alternatives

```text
Owner:   rutoken-start.cmd  ->  hidden PIN prompt (once)  ->  verify on token  ->  DPAPI cache (3h)
Clients: ssh -I <DLL> + SSH_ASKPASS  ->  askpass returns PIN  ->  signature computed inside token
Revoke:  unplug token (hardware)  /  rutoken-stop.cmd (instant)  /  3h TTL expiry  /  reboot
```

### Why Not Built-in Windows `ssh-agent`?

PKCS#11 support in Win32-OpenSSH's `ssh-agent` has been broken across multiple layers for years:
- [`PowerShell/Win32-OpenSSH#1548`](https://github.com/PowerShell/Win32-OpenSSH/issues/1548) — `ssh.exe -I` works with smart cards, while `ssh-add -s` fails (`ssh-agent` service runs as `SYSTEM` and cannot access user smart cards).
- [`PowerShell/Win32-OpenSSH#2486`](https://github.com/PowerShell/Win32-OpenSSH/issues/2486) — running `ssh-agent -d` in user mode fails with registry ACL errors (`cannot create agent root reg key, ERROR:5`) and crashes after requests.
- [`PowerShell/Win32-OpenSSH#1921`](https://github.com/PowerShell/Win32-OpenSSH/issues/1921) — missing `ssh-askpass` integration for PKCS#11 in agent flows.
- [`PowerShell/Win32-OpenSSH#2341`](https://github.com/PowerShell/Win32-OpenSSH/issues/2341) — built-in agent persists smart-card PIN material in the registry.
- Git for Windows' MSYS `ssh-agent` / `ssh.exe` crashes when loading native `rtPKCS11ECP.dll`.

Meanwhile, `ssh.exe -I <PKCS11_DLL>` combined with `SSH_ASKPASS` + `SSH_ASKPASS_REQUIRE=force` works cleanly with zero custom binaries.

### Threat Model & Honest Limitations

What this scheme **protects against**:
- Key exfiltration (private key is `never extractable` on the token).
- Unauthorized signing after the token is unplugged, after `rutoken-stop.cmd`, or after the 3-hour window expires.
- Other Windows accounts on the same PC or copied cache files on another machine (DPAPI `CurrentUser` scope).
- Accidental PIN retry exhaustion caused by a typo during hidden input (`rutoken-start.ps1` verifies the PIN against the token before caching).

What this scheme **does NOT protect against** (deliberate trade-offs):
- **Processes under your own Windows account during an active 3-hour window:** any process running as `CurrentUser` (including an active LLM agent) can technically call `ProtectedData::Unprotect` on `%TEMP%\rutoken-pin.dat`. In this model, the PIN acts as a **time-limited user consent token**, not the primary cryptographic secret — once the USB token is removed, a stolen PIN alone cannot sign anything.
- **Brief CLI argument visibility during `rutoken-start.ps1`:** `pkcs11-tool.exe` does not read the PIN from stdin reliably on Windows, so `rutoken-start.ps1` passes `--pin` on the command line for ~100 ms during startup verification. Local processes with `CurrentUser` / elevated visibility (or Process Creation auditing) could observe it — the same trust boundary as `CurrentUser` DPAPI, documented here for transparency.

### Comparison with Existing Tools

| Approach | Summary | Trade-off vs. This Kit |
|---|---|---|
| **[putty-cac](https://github.com/NoMoreFood/putty-cac)** | PuTTY + Pageant fork with PKCS#11/CAPI/FIDO2 | Mature, but requires switching from OpenSSH to the PuTTY/Pageant stack |
| **YubiKey + `gpg-agent` (Gpg4win)** | OpenPGP applet with in-memory PIN cache | Great if you use YubiKey OpenPGP; does not work with Rutoken PKCS#11 ECDSA |
| **[PKCS11SSHAgent](https://github.com/Sanmilie/PKCS11SSHAgent)** | Native Windows PKCS#11 + Pageant + CNG agent | Separate third-party daemon binary; no built-in 3h agent-session kill-switch |
| **WSL `ssh-agent`** | Run Linux OpenSSH + PKCS#11 inside WSL | Requires routing all Windows/agent SSH calls through WSL and USB passthrough (`usbipd`) |
| **This kit (`ssh -I` + `SSH_ASKPASS` + DPAPI)** | ~150 lines of auditable PowerShell + built-in `ssh.exe` | Zero background daemons, hard 3h TTL, instant `stop` / unplug revoke; requires OpenSC `pkcs11-tool.exe` for PIN pre-verification |

---

## Other PKCS#11 Tokens (YubiKey PIV, JaCarta, eToken)

> **Disclaimer:** This kit has been field-tested **only on Rutoken ECP** (x64 `rtPKCS11ECP.dll`). The notes below describe architectural compatibility and have **not** been tested on live YubiKey/JaCarta hardware.

Architecturally, the scripts are token-agnostic: everything goes through standard PKCS#11 (`ssh -I <DLL>` and `pkcs11-tool --module <DLL>`). You can point `rutoken-start.ps1` at another vendor's x64 PKCS#11 DLL via `-DllPath` (and optionally `-Slot`), for example:
- **YubiKey 5 (PIV applet):** `libykcs11.dll` (from Yubico PIV Tool) or `opensc-pkcs11.dll` (from OpenSC).
- **JaCarta / SafeNet eToken:** the vendor's x64 PKCS#11 library.

**Important YubiKey differences to keep in mind:**
1. **Mature native alternatives exist for YubiKey on Windows:** `gpg-agent` (Gpg4win, OpenPGP key, in-memory PIN cache without a disk file) and FIDO2 `sk-ssh-ed25519`. Using this `SSH_ASKPASS` kit with YubiKey only makes sense if you specifically want **zero background agent daemons + a strict 3-hour TTL + instant `stop` script** for autonomous CLI/LLM agents (where FIDO2 per-command touch is impractical).
2. **Stricter PIV PIN retry counter:** YubiKey PIV allows only **3 consecutive wrong PIN attempts** by default (vs. 10 on Rutoken ECP; both reset on a successful login); unlocking requires the PUK (also 3 attempts).
3. **PIV key policies:** when generating a PIV key in slot `9a` with `ykman`, configure `--pin-policy` and `--touch-policy=never` explicitly if you intend to use it unattended with agents — otherwise the hardware will block waiting for a physical touch.

---

## Files in This Kit

All scripts are pure 7-bit ASCII (safe under any Windows PowerShell 5.1 locale/codepage) and resolve paths via `%~dp0` / `$PSScriptRoot` (place them in `C:\_rutoken\` or any path without spaces/non-ASCII characters).

| File | Role |
|---|---|
| `rutoken-start.cmd` + `rutoken-start.ps1` | Open a 3-hour session: check token visibility, prompt for PIN (hidden), verify PIN against token via `pkcs11-tool`, store DPAPI cache |
| `rutoken-askpass.cmd` + `rutoken-askpass.ps1` | `SSH_ASKPASS` helper: outputs the cached PIN to `ssh.exe` while the cache is < 3 hours old |
| `rutoken-stop.cmd` + `rutoken-stop.ps1` | Instantly revoke the session (deletes the DPAPI PIN cache) |

---

## Step 0. Prerequisites

1. **OS:** Windows 10 / 11 x64, PowerShell 5.1+.
2. **System OpenSSH client 8.4+:**
   ```powershell
   ssh -V
   ```
   Expected: `OpenSSH_for_Windows_8.4p1` or newer (e.g., `9.5p2`).
   - Install if missing: *Settings → Apps → Optional Features → OpenSSH Client*.
   - **Why 8.4+ is mandatory:** `SSH_ASKPASS_REQUIRE=force` was introduced in OpenSSH 8.4. Older Windows 10 builds shipping OpenSSH 8.1 silently ignore it — upgrade Win32-OpenSSH (e.g., from `PowerShell/Win32-OpenSSH` releases or `winget`).
3. **Rutoken Driver + x64 PKCS#11 DLL:**
   Install **Rutoken Drivers** / **Rutoken Control Center (PKI Client)**. Verify the x64 library exists (`System32`, NOT `SysWOW64`):
   ```powershell
   Test-Path "C:\Windows\System32\rtPKCS11ECP.dll"
   # Expected: True
   ```
4. **OpenSC (`pkcs11-tool.exe` x64):**
   Required for key generation (Step 1) and PIN verification before caching in `rutoken-start.ps1`. Install x64 OpenSC from [`OpenSC/OpenSC`](https://github.com/OpenSC/OpenSC/releases). Verify:
   ```powershell
   Test-Path "C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe"
   # Expected: True
   ```
5. **Smart Card Service (`SCardSvr`):**
   Required PC/SC bridge between Windows and PKCS#11:
   ```powershell
   Get-Service SCardSvr
   ```
   If `Stopped`, enable and start it from an elevated PowerShell:
   ```powershell
   Set-Service SCardSvr -StartupType Automatic
   Start-Service SCardSvr
   ```
6. **Do NOT touch the Windows `ssh-agent` service** — it is unused here; leave it at its defaults.

---

## Step 1. Token Preparation & Key Generation (Once per Token)

> If your key is already on the token (e.g., setting up a second PC), skip to Step 2/3.

### 1.1. Change the Default PIN

Insert the Rutoken, open **Rutoken Control Center**, and:
- Change the factory **User PIN** (typically `12345678`) to your own PIN.
- Make sure you know and safely record the **SO PIN (Admin PIN / PUK)** (factory default is typically `87654321`; optionally change it too).

> **Note on Rutoken ECP PIN retries:** Rutoken ECP allows **10 consecutive wrong User PIN attempts** by default. A successful login resets the counter back to 10, but 10 consecutive failures (for example, if an unverified typo were cached and retried by an agent) lock the User PIN until unlocked with the SO PIN (via Control Center or `pkcs11-tool --unlock-pin`). Remaining attempts are shown in Rutoken Control Center.

### 1.2. Inspect Slots & Verify Hardware ECDSA P-384 Support

```powershell
$PKCS11  = "C:\Windows\System32\rtPKCS11ECP.dll"
$P11TOOL = "C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe"

# List slots (note the slot ID of your token, usually 0x0)
& $P11TOOL --module $PKCS11 --list-slots

# Confirm hardware ECDSA mechanisms supporting 384-bit curves
& $P11TOOL --module $PKCS11 -M | Select-String "ECDSA"
```

Look for hardware (`hw`) mechanisms covering 384 bits, e.g.:
- `ECDSA-KEY-PAIR-GEN, keySize={256,521}, hw`
- `ECDSA-SHA384, keySize={256,521}, hw`

### 1.3. Generate the Key Pair on the Token

You will be prompted for your User PIN:

```powershell
& $P11TOOL --module $PKCS11 --login --keypairgen --key-type EC:secp384r1 --id 01 --label "ssh-ecdsa-p384" --usage-sign
```

If multiple smart cards/readers are attached, add `--slot <ID>` (from `--list-slots`).

Expected properties of created objects:
- Private key: `sensitive, always sensitive, never extractable, local`, usage `sign`.
- Public key: `EC_POINT 384 bits`, `secp384r1`.

### 1.4. Export the OpenSSH Public Key Directly

No PIN and no DER/PEM conversion needed:

```powershell
ssh-keygen -D "C:\Windows\System32\rtPKCS11ECP.dll"
```

Expected output:
```text
ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ... ssh-ecdsa-p384
```

Record the fingerprint (useful for checking server auth logs and verifying the token on other machines):
```powershell
ssh-keygen -D "C:\Windows\System32\rtPKCS11ECP.dll" | ssh-keygen -lf -
```

---

## Step 2. Install the Public Key on Target Server(s)

Append (`>>`, never overwrite) the `ecdsa-sha2-nistp384 ...` line to `~/.ssh/authorized_keys`:

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo 'ecdsa-sha2-nistp384 AAAA... ssh-ecdsa-p384' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

> Do not remove existing fallback keys or passwords until you confirm token login succeeds and verify its fingerprint in server auth logs.

---

## Step 3. Test Manual Login (Interactive PIN)

```powershell
ssh -I "C:\Windows\System32\rtPKCS11ECP.dll" user@<HOST>
```

Expected: `Enter PIN for '<token label>':`, then login.

Verify on the server that authentication actually used the token's ECDSA key (not a silent fallback to `~/.ssh/id_*`):
```bash
grep Accepted /var/log/auth.log | tail -3
# or on systemd hosts: journalctl -u ssh -u sshd -n 20 | grep Accepted
```
Look for `Accepted publickey ... ECDSA SHA256:<fingerprint from Step 1.4>`.

---

## Step 4. Install the Scripts

Copy the 6 script files (`rutoken-start.*`, `rutoken-askpass.*`, `rutoken-stop.*`) into `C:\_rutoken\` (or another directory without spaces/non-ASCII characters).

The `.cmd` wrappers invoke PowerShell with `-NoProfile -ExecutionPolicy Bypass`, so you do not need to relax Windows' default `Restricted` execution policy.

---

## Step 5. Start a Session & Run the Mandatory Revocation Test

### 5.1. Activate a 3-Hour Session

```powershell
C:\_rutoken\rutoken-start.cmd
```

This verifies token visibility, prompts for PIN (hidden), verifies the PIN against the token via `pkcs11-tool --login`, writes the DPAPI-encrypted cache to `%TEMP%\rutoken-pin.dat`, and prints the session window and cheat sheet.

*(If you have multiple smart-card readers, pass `-Slot 0x1` or `-DllPath <path>`.)*

### 5.2. Test Non-Interactive SSH (No PIN Prompt)

PowerShell:
```powershell
$env:SSH_ASKPASS="C:\_rutoken\rutoken-askpass.cmd"
$env:SSH_ASKPASS_REQUIRE="force"
ssh -I "C:\Windows\System32\rtPKCS11ECP.dll" -o ConnectTimeout=15 user@<HOST> "echo OK"
```

`cmd.exe`:
```cmd
set "SSH_ASKPASS=C:\_rutoken\rutoken-askpass.cmd" && set "SSH_ASKPASS_REQUIRE=force" && ssh -I "C:\Windows\System32\rtPKCS11ECP.dll" -o ConnectTimeout=15 user@<HOST> "echo OK"
```

Expected output: `OK` with no prompt.

### 5.3. Verify Revocation (All 3 Checks Required)

1. **Hardware revoke:** unplug the USB token → repeat Step 5.2 → must fail (`returned no slots` / `Permission denied`).
2. **Software revoke:** plug the token back in, run `C:\_rutoken\rutoken-start.cmd`, then run `C:\_rutoken\rutoken-stop.cmd` → repeat Step 5.2 → must fail (cache deleted).
3. **Restore:** run `C:\_rutoken\rutoken-start.cmd` again → Step 5.2 returns `OK`.

> If check 1 or 2 still succeeds, `ssh` silently fell back to a file key in `~/.ssh/` or password auth. For strict hardware-only enforcement, remove file keys from the server's `authorized_keys` (and optionally disable `PasswordAuthentication` in `sshd_config`, keeping an out-of-band console/KVM recovery path).

---

## Step 6. Git over SSH (Git for Windows)

Git for Windows defaults to its bundled MSYS `ssh.exe`, which crashes when loading `rtPKCS11ECP.dll`. Point Git to Windows' native Win32-OpenSSH instead:

```powershell
git config --global core.sshCommand 'C:/Windows/System32/OpenSSH/ssh.exe -I "C:/Windows/System32/rtPKCS11ECP.dll"'
```

`git fetch/pull/push` over SSH will now prompt interactively when no askpass env is set, and run non-interactively during a `rutoken-start.cmd` window when `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE=force` are set.

---

## Step 7. Operational Caveats & AI Agent Prompt Template

### Critical Caveats

- **Do NOT add `-o IdentitiesOnly=yes`:** it breaks PKCS#11 (`-I`) in Win32-OpenSSH.
- **Run `ssh` calls sequentially:** a single hardware token does not handle concurrent signing sessions well; batch long operations into a single `ssh` invocation.
- **Never retry in a loop on auth failure:** `Permission denied` or `PKCS#11 login failed` means the window expired or the token was removed; retry loops risk burning PIN attempts.
- **`scp` does not work with PKCS#11 tokens here:** transfer files by piping through `ssh`:
  ```cmd
  set "SSH_ASKPASS=C:\_rutoken\rutoken-askpass.cmd" && set "SSH_ASKPASS_REQUIRE=force" && ssh -I "C:\Windows\System32\rtPKCS11ECP.dll" user@<HOST> "cat > /tmp/file" < local_file
  set "SSH_ASKPASS=C:\_rutoken\rutoken-askpass.cmd" && set "SSH_ASKPASS_REQUIRE=force" && ssh -I "C:\Windows\System32\rtPKCS11ECP.dll" user@<HOST> "cat /remote/file" > local_file
  ```
- **`%TEMP%` consistency:** the cache lives at `%TEMP%\rutoken-pin.dat`. Sandboxed shells/IDEs that override `TEMP` will not see it; temp-file cleaners may clear it before 3h (simply re-run `rutoken-start.cmd`).
- **Prompt-injection hygiene:** run `rutoken-stop.cmd` or unplug the token before asking an AI agent to analyze untrusted repositories, external logs, or web pages.
- **Least privilege:** use a dedicated non-root user with scoped `sudo` for routine agent tasks, and separate keys/tokens for staging vs. production.

### System Rule Template for AI/LLM Coding Agents

```markdown
## SSH & Git via Hardware Token (PKCS#11)
- For any non-interactive `ssh` or SSH `git` command, always set `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE=force`:
  - PowerShell: `$env:SSH_ASKPASS="C:\_rutoken\rutoken-askpass.cmd"; $env:SSH_ASKPASS_REQUIRE="force"`
  - cmd.exe: `set "SSH_ASKPASS=C:\_rutoken\rutoken-askpass.cmd" && set "SSH_ASKPASS_REQUIRE=force"`
  - For direct `ssh`: `ssh -I "C:\Windows\System32\rtPKCS11ECP.dll" -o ConnectTimeout=15 user@<HOST> "<command>"`
- Hard rules:
  - Do NOT add `-o IdentitiesOnly=yes` (breaks PKCS#11 in Win32-OpenSSH).
  - On `Permission denied` or `PKCS#11 login failed`, do NOT retry in a loop — ask the owner to run `rutoken-start.cmd`.
  - Run `ssh` calls strictly sequentially (single hardware token).
  - `scp` does not work with the token — transfer files via pipe (`ssh ... "cat > /tmp/file" < local` / `ssh ... "cat /remote" > local`).
```

---

## Moving to a Second PC

The private key travels physically with the token. On another Windows machine:
1. Complete **Step 0** (OpenSSH 8.4+, Rutoken x64 driver, OpenSC x64, `SCardSvr`).
2. Copy the 6 script files to `C:\_rutoken\`.
3. Plug in the token, verify the fingerprint (`ssh-keygen -D "C:\Windows\System32\rtPKCS11ECP.dll" | ssh-keygen -lf -`), and run **Step 3** and **Step 5**.

## License

[MIT](LICENSE)
