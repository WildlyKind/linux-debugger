#!/bin/bash
cd "$(dirname "$0")/.." || exit 1

normalize() {
    sed -E 's/0x[0-9a-f]{6,}/0xADDR/g; s/\+0x[0-9a-f]+/+OFF/g'
}

pass=0
fail=0
for cmd in tests/cases/*.cmd; do
    name=$(basename "$cmd" .cmd)
    prog=$(sed -n '1s/^# prog: *//p' "$cmd")
    actual=$(timeout 20 ./dbg "tests/bin/$prog" < "$cmd" 2>&1 | normalize)
    exp="tests/cases/$name.expected"
    if [ -n "$UPDATE" ]; then
        printf '%s\n' "$actual" > "$exp"
        echo "updated $name"
        continue
    fi
    if [ "$actual" == "$(cat "$exp" 2>/dev/null)" ]; then
        echo "PASS $name"
        pass=$((pass + 1))
    else
        echo "FAIL $name"
        fail=$((fail + 1))
        diff <(printf '%s\n' "$actual") "$exp" | head -20
    fi
done
[ -n "$UPDATE" ] && exit 0
echo "passed: $pass, failed: $fail"
[ "$fail" -eq 0 ]
