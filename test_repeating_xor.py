"""Offline test for repeating-key XOR breaking in the decode-ladder."""
import sys, os, base64, random
sys.path.insert(0, os.path.expanduser("~/ctf-solver"))
from krypt5 import recipes

def rep_xor(pt: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))

FR = recipes.DEFAULT_FLAG_RE
ok = 0; total = 0
def check(name, got, want):
    global ok, total
    total += 1
    p = got and got[0] == want
    print(f"  [{'PASS' if p else 'FAIL'}] {name}: {got!r}")
    if p: ok += 1

# 1. pure flag XOR multi-byte key, offset 0, prefix known
flag = "L3m0nCTF{agent_loop_and_tools_really_run}"
ct = rep_xor(flag.encode(), b"STARLIGHT")
check("multibyte key=STARLIGHT (prefix=L3m0nCTF)", recipes.magic(ct, FR, prefix="L3m0nCTF"), flag)

# 2. short key, pure flag, prefix known (realistic campaign case)
flag2 = "flag{repeating_xor_is_classic_crypto}"
ct2 = rep_xor(flag2.encode(), b"KEY")
check("short key=KEY (prefix=flag)", recipes.magic(ct2, FR, prefix="flag"), flag2)

# 3. flag embedded in SHORT non-English binary -> must abstain-or-solve, never wrong
flag3 = "flag{crib_dragging_the_known_prefix_works}"
blob = b"NOTE: transmission follows >>> " + flag3.encode() + b" <<< end"
ct3 = rep_xor(blob, b"MOONBEAM")
total += 1
r3 = recipes.magic(ct3, FR, prefix="flag")
if r3 is None or r3[0] == flag3:
    print(f"  [PASS] short embedded abstains-or-solves (never wrong): {r3!r}"); ok += 1
else:
    print(f"  [FAIL] short embedded emitted WRONG flag: {r3!r}")

# 4. base64 OF a repeating-xor'd flag -> ladder must compose
flag4 = "flag{layered_b64_then_repeating_xor}"
inner = rep_xor(flag4.encode(), b"NEBULA")
ct4 = base64.b64encode(inner)
check("base64(repeat-xor) composition (prefix=flag)", recipes.magic(ct4, FR, prefix="flag"), flag4)

# 5. FALSE POSITIVE guard: random binary, no prefix -> must be None
random.seed(7)
noise = bytes(random.randrange(256) for _ in range(400))
total += 1
r = recipes.magic(noise, FR)
if r is None:
    print(f"  [PASS] random noise no-FP: None"); ok += 1
else:
    print(f"  [FAIL] random noise no-FP: {r!r}")

# 6. pathological: 12-byte key, bare 44-byte flag (3 bytes/column) is genuinely
#    ambiguous -> the solver must ABSTAIN (None), never emit a wrong flag.
flag6 = "picoCTF{deterministic_beats_the_llm_here_42}"
ct6 = rep_xor(flag6.encode(), b"CORRELATION!")
total += 1
r6 = recipes.magic(ct6, FR, prefix="picoCTF")
if r6 is None or r6[0] == flag6:
    print(f"  [PASS] pathological 12-byte key abstains-or-solves: {r6!r}"); ok += 1
else:
    print(f"  [FAIL] pathological emitted WRONG flag: {r6!r}")

# 7. realistic: flag embedded in a paragraph, 10-byte key — enough text per column for
#    frequency to break it (the cryptopals case).
flag7 = "flag{english_frequency_breaks_repeating_key_xor}"
para = ("The quick brown fox jumps over the lazy dog near the river bank while the "
        "evening settles over the valley and the message reads " + flag7 + " written "
        "plainly in the open before the channel closes quietly over the ridge below.")
ct7 = rep_xor(para.encode(), b"NIGHTOWL01")
check("flag in English paragraph, 10-byte key (prefix=flag)",
      recipes.magic(ct7, FR, prefix="flag"), flag7)

# 8. abstain on short random ciphertext even WITH a prefix (no real flag present).
random.seed(99)
noise2 = bytes(random.randrange(256) for _ in range(120))
total += 1
r8 = recipes.magic(noise2, FR, prefix="flag")
if r8 is None:
    print(f"  [PASS] short noise + prefix abstains: None"); ok += 1
else:
    print(f"  [FAIL] short noise + prefix false flag: {r8!r}")

print(f"\n  {ok}/{total} passed")
sys.exit(0 if ok == total else 1)
