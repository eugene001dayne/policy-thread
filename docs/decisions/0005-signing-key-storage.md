# 0005: Where the signing key lives and how it is protected

Date: 2026-12-20
Status: Accepted

## Context
The private key is what makes records trustworthy: whoever
holds it can sign. With a local-first product the key lives on
the user's own machine.

## Decision
- One data folder per operating-system user:
  - POLICYTHREAD_HOME, if set. It must be an absolute path. A
    relative path would depend on where the program happened
    to be started, so it is refused.
  - Windows: %LOCALAPPDATA%\PolicyThread
  - macOS: ~/Library/Application Support/PolicyThread
  - Linux: $XDG_DATA_HOME/policythread, or
    ~/.local/share/policythread
- The private key is the file signing-key.pem in that folder:
  Ed25519, PEM, PKCS#8, not encrypted. It is created on first
  use.
- The key file is created with exclusive create. It is never
  overwritten and never replaced silently. If the file is
  missing, a key is created. If it exists but is damaged or the
  wrong type, the program stops with a clear error. A silently
  replaced key would break the chain's continuity.
- On Linux and macOS the folder is private to the user (0700)
  and the file is readable only by the user (0600). On Windows
  we rely on the permissions of the user's profile folder.
  Python's standard library cannot set or check Windows
  permissions, so we claim nothing more.
- Public keys are not kept in this file. They are stored with
  the records, so records signed by older keys keep verifying.

## Intent
The key stays where only the user can reach it, and the program
can never lose or swap it without the user knowing.

## Alternatives rejected
- Passphrase-encrypted key: the server must start unattended,
  and a passphrase kept in an environment variable buys little.
- Key in the project folder or database: it could be committed
  to Git or copied along with the data.
- Operating-system keychain: differs on every system and needs
  extra dependencies. We may revisit this.

## Consequences
- Anyone who can read the file can sign as the user. Back it up
  like a password.
- If the key is lost, new records cannot continue under the
  same identity. Old records still verify.
- Backups of the data folder must include the key file.
