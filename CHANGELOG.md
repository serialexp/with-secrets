# Changelog

## 0.1.0 (2026-12-29)

### BREAKING CHANGES

- feat!: support several YubiKeys per store with ws key and ws migrate

### Features

- initial with-secrets — two-factor local secrets manager
- add get, scope inheritance, import improvements, and release tooling
- add ws rotate for passphrase rotation and compare-and-swap saves
- register a YubiKey with one touch when it supports hmac-secret-mc

### Bug Fixes

- name the existing YubiKey in the ws key add unlock prompt
- ask for the new YubiKey after unlocking in ws key add

### Chores

- add justfile for local test, build and install

