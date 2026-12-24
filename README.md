# EU Cyber Resilience Act (CRA) — Hardened STM32 RTOS Smart Lock & Vault

**Target Hardware:** STMicroelectronics Nucleo-F401RE (ARM Cortex-M4) | **RTOS:** Zephyr RTOS | **SBOM:** SPDX 2.3 | **Signing:** Sigstore Cosign OIDC

An industrial embedded firmware reference implementation demonstrating **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Annex I** technical security controls, hardware protection mechanisms, and automated supply-chain compliance artifacts.

---

## Embedded EU CRA Security Controls Implemented

| EU CRA Annex I Requirement | Firmware / Pipeline Implementation |
| :--- | :--- |
| **Memory & Kernel Hardening** | ARM Memory Protection Unit (`CONFIG_ARM_MPU`), hardware stack protection, stack canaries (`CONFIG_STACK_CANARIES`), and zero dynamic kernel heap (`CONFIG_HEAP_MEM_POOL_SIZE=0`). |
| **Cryptographic Access Control** | Constant-time PIN authentication paired with **PSA Crypto HMAC-SHA256** challenge-response proofs (`src/access_ctrl.c`), brute-force lockout protection, and auto-relock timers. |
| **Physical Tamper & Zeroization** | Hardware GPIO interrupt on STM32 User Button (`PC13`) immediately locks the actuator (`PA5`) and zeroizes in-memory PSA cryptographic keys. |
| **Authenticated Encryption** | **PSA Crypto ChaCha20-Poly1305 AEAD** telemetry protection with monotonic anti-replay nonces (`src/secure_comm.c`). |
| **Resilience & Audit Logging** | STM32 Independent Watchdog (`IWDG`) anti-hang protection (`src/watchdog_mgr.c`) and thread-safe circular security audit ring buffer (`src/audit_log.c`). |
| **Build-Time SPDX SBOM** | Compiler-verified **SPDX 2.3 SBOM** (`west spdx`) capturing the Zephyr kernel, CMSIS, STM32Cube HAL, MbedTLS/PSA Crypto, and all application C/H files. |
| **Exploitability Triage (VEX)** | Signed **OpenVEX** statement ([`vex.openvex.json`](./vex.openvex.json)) documenting disabled X.509/TLS attack surfaces (`not_affected`). |
| **Artifact Integrity & CVD** | Keyless **Sigstore Cosign** signing & automated verification of firmware binary, SBOM, and VEX bundles, plus [`SECURITY.md`](./SECURITY.md) and [`FLASH_PROCEDURE.md`](./FLASH_PROCEDURE.md). |

---

## Interactive UART Security Console (`115200 8N1`)

Flash `stm32f401re-firmware.bin` onto an **STM32 Nucleo-F401RE** via ST-Link USB drag-and-drop and interact over UART:

* `HELP` / `STATUS` — Inspect MCU uptime, Secure Boot/RDP state, and AEAD transport status
* `LOCK_STATUS` / `GET_CHALLENGE` — View lock state, tamper status, and active 32-bit nonce
* `UNLOCK CRA2026` — Authenticate and energize lock actuator (`LD2`) for 5 seconds
* `SEC_COMM_ENABLE` / `SEC_COMM_DISABLE` — Toggle ChaCha20-Poly1305 AEAD payload encryption
* `SEC_BOOT_ENABLE` / `SEC_BOOT_DISABLE` — Toggle Secure Boot & Flash RDP policy state
* `DUMP_AUDIT` / `TAMPER_RESET` / `REBOOT_SAFE` — Inspect security logs, reset tamper alerts, or warm-reboot
