# Changelog

## Unreleased

- Added checked conversions for Linux-PAM status codes and callback flags.
  Missing or conflicting credential operations and password phases return
  distinct errors. Unknown flag bits remain available to callers.
