---
type: improvement
---
- `lore-s3-postgres`: Uses the native signed S3 client for bucket versioning and
  payload operations. Startup refuses enabled or suspended versioning and fails
  when the versioning configuration cannot be read completely.
