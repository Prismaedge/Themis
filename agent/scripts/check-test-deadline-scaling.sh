#!/bin/sh
# Reject raw subprocess deadlines in tracked Go tests; use testwait.Deadline.
set -eu

files=$(git ls-files 'internal/**/*_test.go' 2>/dev/null) || {
  printf '%s\n' 'could not enumerate tracked test files' >&2
  exit 1
}
if [ -z "$files" ]; then
  printf '%s\n' 'no tracked internal test files' >&2
  exit 1
fi
while IFS= read -r file; do
  if [ ! -r "$file" ]; then
    printf 'cannot read tracked test file: %s\n' "$file" >&2
    exit 1
  fi
done <<EOF
$files
EOF

matches=$(git grep -n 'context.WithTimeout' -- 'internal/**/*_test.go' || true)
if [ -z "$matches" ]; then
  exit 0
fi
# Remove the safe wrapper before looking for raw duration units. A comment that
# merely names the wrapper is not removed and cannot hide a raw deadline.
sanitized=$(printf '%s\n' "$matches" | sed -E 's/testwait\.Deadline[[:space:]]*\([^)]*\)//g')
if printf '%s\n' "$sanitized" | grep -Eq 'time\.(Nanosecond|Microsecond|Millisecond|Second|Minute|Hour)'; then
  printf '%s\n' 'Unscaled deadline: use testwait.Deadline for subprocess timeouts' >&2
  exit 1
fi
exit 0
