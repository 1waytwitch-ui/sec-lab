<p align="center"><img src="assets/banner.svg" alt="SEC LAB — Windows Security &amp; Vulnerability Intelligence" width="100%"></p>

<p align="center"><a href="README.md">English</a> · <a href="README.fr.md">Français</a></p>

# SEC LAB 1.0.0 · Release Candidate 2

**Windows x64 · Local first · MIT · v1.0.0-rc.2**

SEC LAB is a French-language desktop application that helps you review Windows protections, installed software and potential vulnerabilities before sensitive work. This unsigned candidate is intended for evaluation. RC.2 is available as a public prerelease.

Use the four Vulnerabilities counters to filter confirmed CVEs, pending reviews, scoped exclusions and unevaluated products. Expand details to copy an official link. Visual C++ package and DLL evidence is separated by architecture. A version match alone never confirms a CVE.

## What you can do

- Run an offline audit as a standard user. Review permissions, startup items, accounts, network exposure and backup indicators. Inspect a local 4688 event export when available.
- Compare software versions with locally available vulnerability rules. Inspect CPE and PURL evidence, unresolved matches and support status. Download public catalogs manually, then run another audit.
- Open a severity counter and review the supporting evidence. SL-1 presents observed risk and confidence separately. Missing evidence can prevent a score.
- Simulate a correction, record a decision and check again after a manual intervention. Windows repairs and the privileged collector are disabled.
- Start optional monitoring explicitly and stop it from any page. Reports stay local under Windows DPAPI. Plaintext exports need review before sharing.

![Dashboard in an isolated Windows VM](website/dashboard.png)

## Evidence and limits

The reference run matched **138/155** identities and evaluated **38/155** products at least partially. The offline VM measured **68/81** checks. **11 SL-1 assertions** passed. These are separate tests. The baseline screenshot and counts describe the earlier engine qualification, not an antivirus verdict on the new files.

CVE coverage is partial. No independent audit or digital signature is available. Byte-for-byte reproducibility has not been demonstrated. A high score cannot rule out compromise. See [test context](website/docs/Bilan.md) and [internal review](Audit.md).

## Evaluate the candidate

The [release page](https://github.com/1waytwitch-ui/sec-lab/releases/tag/v1.0.0-rc.2) and [official site](https://1waytwitch-ui.github.io/sec-lab/) provide downloads and verification instructions. Verify SHA-256 against a separately trusted manifest before opening a file. Extract the full portable ZIP in a private local folder. Run SEC-LAB.exe as a standard user on Windows 11 x64 with Windows PowerShell 5.1 and .NET Framework 4.8 or later. Use `--portable` to keep data next to the executable. Setup installs the same executable and LICENSE for the current user.

[Build and verify](Build.md) · [SBOM](SBOM.cdx.json) · [User guide (FR)](Guide.md) · [Method](docs/METHODOLOGY.md) · [Privacy](PRIVACY.md) · [Report a security issue](SECURITY.md) · [Third-party components](Dependances.md)

**Don't trust. Verify.**

Engineered by Pigeon chanceux

[MIT](LICENSE) · Copyright (c) 2026 Pigeon chanceux

For 7-Zip, Firefox, Thunderbird, Node.js, VLC and TeamViewer, the audit checks selected Program Files locations and adjacent runtime DLLs. Registry MSI markers, offline signatures and PE versions do not prove use or patch status.
