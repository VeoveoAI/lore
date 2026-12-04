---
type: fix
---

- `lore-transport`: Fixed a supplied access token replacing an explicitly supplied identity
  token. Access-only callers continue to discover their repositories through the native
  repository-service fallback, while repository and custom-resource calls keep their
  authorization credential separate from their identity credential.
