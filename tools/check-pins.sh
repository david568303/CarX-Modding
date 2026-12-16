#!/usr/bin/env bash
# check-pins.sh - verify SHA-256 pins in xtask/src/pinned.rs against files in
# this repository.
#
# For every pinned file whose repo-relative path is known and which exists in
# the working tree, the file's SHA-256 is compared with the pinned value.
# Pinned files that are absent from the repo are reported as ABSENT (not
# downloaded, not failed). Pins with no repo-relative path are reported as
# NOPATH. Nothing is downloaded and nothing is modified.
#
# Exit status: 0 if every present file matches its pin, 1 on any mismatch or
# unreadable pin, 2 if pinned.rs cannot be read.

set -u
set -o pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd -- "$script_dir/.." && pwd)"
pinned="$root/xtask/src/pinned.rs"

if [[ ! -r "$pinned" ]]; then
    echo "check-pins: cannot read $pinned" >&2
    exit 2
fi

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "check-pins: sha256sum is required" >&2
    exit 2
fi

# Read a `pub const NAME: &str = "value";` string from pinned.rs (CRLF-safe).
const_value() {
    local name="$1"
    tr -d '\r' < "$pinned" \
        | sed -n -E "s/^pub const ${name}: &str = \"([^\"]*)\";.*/\1/p" \
        | head -n 1
}

# Pairs of "<sha constant>:<path constant>". An empty path constant means the
# pin covers a file whose repo location is not recorded in pinned.rs.
pairs=(
    "BEPINEX_ARCHIVE_SHA256:"
    "REVIEWED_RUNTIME_SHA256:"
    "DOBBY_SOURCE_SHA256:"
    "DOBBY_RESOURCE_SHA256:DOBBY_RESOURCE"
    "DOBBY_INTEGRATION_SHA256:DOBBY_INTEGRATION"
    "CAPSTONE_SOURCE_SHA256:"
    "CAPSTONE_PATCH_SHA256:CAPSTONE_PATCH"
    "CAPSTONE_RESOURCE_SHA256:CAPSTONE_RESOURCE"
    "CAPSTONE_INTEGRATION_SHA256:CAPSTONE_INTEGRATION"
    "IL2CPP_SOURCE_SHA256:"
    "IL2CPP_AUDITED_RUNTIME_SHA256:"
    "IL2CPP_ORIGINAL_COMMON_SHA256:"
)

# Every *_SHA256 constant in pinned.rs must appear in the table above, so a
# newly added pin cannot be silently skipped.
mapped=" "
for pair in "${pairs[@]}"; do
    mapped+="${pair%%:*} "
done
unmapped=0
while IFS= read -r sha_name; do
    if [[ "$mapped" != *" $sha_name "* ]]; then
        echo "UNMAPPED  $sha_name (add it to the table in check-pins.sh)"
        unmapped=$((unmapped + 1))
    fi
done < <(tr -d '\r' < "$pinned" | sed -n -E 's/^pub const ([A-Z0-9_]+_SHA256): &str.*/\1/p')

n_match=0
n_mismatch=0
n_absent=0
n_nopath=0
n_bad=0

for pair in "${pairs[@]}"; do
    sha_const="${pair%%:*}"
    path_const="${pair#*:}"

    want="$(const_value "$sha_const")"
    if [[ ! "$want" =~ ^[0-9a-f]{64}$ ]]; then
        echo "BAD-PIN   $sha_const: value is not 64 lowercase hex digits"
        n_bad=$((n_bad + 1))
        continue
    fi

    if [[ -z "$path_const" ]]; then
        echo "NOPATH    $sha_const: no repo-relative path recorded in pinned.rs"
        n_nopath=$((n_nopath + 1))
        continue
    fi

    rel="$(const_value "$path_const")"
    if [[ -z "$rel" ]]; then
        echo "BAD-PIN   $path_const: path constant not found in pinned.rs"
        n_bad=$((n_bad + 1))
        continue
    fi

    file="$root/$rel"
    if [[ ! -f "$file" ]]; then
        echo "ABSENT    $rel (pinned by $sha_const; not in repo, not downloaded)"
        n_absent=$((n_absent + 1))
        continue
    fi

    got="$(sha256sum -- "$file" | cut -d' ' -f1)"
    if [[ "$got" == "$want" ]]; then
        echo "MATCH     $rel"
        n_match=$((n_match + 1))
    else
        echo "MISMATCH  $rel"
        echo "          pinned: $want"
        echo "          actual: $got"
        n_mismatch=$((n_mismatch + 1))
    fi
done

echo
echo "summary: match=$n_match mismatch=$n_mismatch absent=$n_absent nopath=$n_nopath bad-pin=$n_bad unmapped=$unmapped"

if (( n_mismatch > 0 || n_bad > 0 || unmapped > 0 )); then
    echo "RESULT: FAIL"
    exit 1
fi
if (( n_match == 0 )); then
    echo "RESULT: INCONCLUSIVE (no pinned file present to verify; nothing was checked)"
    exit 0
fi
echo "RESULT: PASS (${n_match} verified; absent and nopath entries were not verified)"
exit 0
