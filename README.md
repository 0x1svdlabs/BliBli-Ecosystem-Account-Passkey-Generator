```
██████╗  █████╗ ███████╗███████╗██╗  ██╗███████╗██╗   ██╗
██╔══██╗██╔══██╗██╔════╝██╔════╝██║ ██╔╝██╔════╝╚██╗ ██╔╝
██████╔╝███████║███████╗███████╗█████╔╝ █████╗   ╚████╔╝ 
██╔═══╝ ██╔══██║╚════██║╚════██║██╔═██╗ ██╔══╝    ╚██╔╝  
██║     ██║  ██║███████║███████║██║  ██╗███████╗   ██║   
╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝╚══════╝   ╚═╝   

 ██████╗ ███████╗███╗   ██╗███████╗██████╗  █████╗ ████████╗ ██████╗ ██████╗ 
██╔════╝ ██╔════╝████╗  ██║██╔════╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
██║  ███╗█████╗  ██╔██╗ ██║█████╗  ██████╔╝███████║   ██║   ██║   ██║██████╔╝
██║   ██║██╔══╝  ██║╚██╗██║██╔══╝  ██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
╚██████╔╝███████╗██║ ╚████║███████╗██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
 ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝

by 0x1svd.labs
```

<h1 align="center">Passkey Generator — BliBli Ecosystem Account</h1>

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-3.10%2B-blue?style=flat-square&logo=python&logoColor=white&labelColor=282c34"/>
  &nbsp;
  <img src="https://img.shields.io/badge/PLATFORM-WINDOWS%20%7C%20LINUX-555?style=flat-square&labelColor=282c34"/>
  &nbsp;
  <img src="https://img.shields.io/badge/WEBAUTHN-FIDO2%20%2F%20WEBAUTHN-00b4d8?style=flat-square&labelColor=282c34"/>
  &nbsp;
  <img src="https://img.shields.io/badge/LICENSE-MIT-f5a623?style=flat-square&labelColor=282c34"/>
</p>

<p align="center">
  <em>Software-based WebAuthn passkey generator specifically built for the BliBli ecosystem<br/>
  (Tiket.com, Blibli, Dekoruma, RANCH) — no hardware TPM or physical authenticator required.</em>
</p>

---

## Overview

**Passkey Generator for BliBli Ecosystem Account** is a tool designed to generate WebAuthn/FIDO2-compatible **software passkeys** for all accounts in the BliBli ecosystem.

The main purpose of this tool is to **automatically generate passkeys** locally using software-based virtual credential emulation — eliminating the need for physical hardware authenticators, USB security keys, or device-embedded TPM modules.

---

## What is a Passkey?

A Passkey is a modern digital authentication method that allows you to sign in to apps or websites without having to type a password. Instead, you simply use your device's screen lock, such as facial recognition (Face ID), fingerprint scanner, or PIN.

### How Does It Work?

Passkeys utilize exceptionally strong cryptographic technology using two separate keys:
* **Public Key**: Stored on the platform's server (the app or website you want to access).
* **Private Key**: Stored securely and encrypted on your local device (such as your phone or laptop) and never shared with the server.

When you log in, the server sends a "Challenge" that can only be solved by your device using your private key, which is unlocked using your biometrics or PIN.

---

## Supported Platforms

This tool is specifically designed for accounts within the BliBli ecosystem that utilize the `account.bliblitiket.com` gateway:

| Platform | URL |
|----------|-----|
|-> Tiket.com | `https://www.tiket.com` |
|-> Blibli | `https://www.blibli.com` |
|-> Dekoruma | `https://www.dekoruma.com` |
|-> RANCH | `https://www.ranch.id` |

---

## Quick Start & How to Run

### 1. Install Dependencies
Make sure you have Python installed (version 3.10 or higher is recommended). Then, install the required libraries using the following command:

```bash
pip install -r requirements.txt
```

### 2. Run the Generator
To generate a new key pair (Private Key & Public Key) locally, run the main script:

```bash
python Passkey_Generator.py
```

### Requirements
Here is the list of minimum dependencies that will be installed:
* `cbor2>=5.4.0`
* `cryptography>=40.0.0`
* `requests>=2.28.0`

---

## License

MIT — see [LICENSE](LICENSE) for details.

---

<p align="center">
  Made with ☕ & 🚬 by <a href="https://github.com/SyaiYesMom">SyaiYesMom</a>
</p>
