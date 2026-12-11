"""0111 review follow-up (RED): two fixes the owner approved on 2026-12-11 ("fix both").

A. `js-siwe-verify` also counts a `SiweMessage` reached through a TypeScript type annotation,
   a member name (`this.msg`, `obj.msg`), a construction to the left of the verify on the same
   line, and a chained call whose argument holds parentheses. A verify on any other name, or
   before (or to the left of) the construction, is still no item.
B. `js-polkadot-keyring`: the confirming `type: 'ethereum'|'ecdsa'` counts only inside the
   same `new Keyring({ ... })` options object, not after it closes.
"""

from __future__ import annotations

import pytest

from unit.test_0111_review_fixes import JWT_VERIFY, KEYRING, SIWE_VERIFY, hits
from unit.test_0111_secp256k1_rows import KEYRING as KEYRING_IMPORT
from unit.test_0111_secp256k1_rows import SIWE

VERIFY = "await {}.verify({{ signature }});"

# --------------------------------------------------------------------------- A. siwe receiver


def _two_lines(built: str, name: str) -> str:
    return f"{SIWE}{built}\n{VERIFY.format(name)}\n"


@pytest.mark.parametrize(("built", "name"), [
    pytest.param("const m: SiweMessage = new SiweMessage(s);", "m", id="const-annotated"),
    pytest.param("let m: SiweMessage = new SiweMessage(s);", "m", id="let-annotated"),
    pytest.param("var m: SiweMessage = new SiweMessage(s);", "m", id="var-annotated"),
    pytest.param("this.msg = new SiweMessage(s);", "this.msg", id="this-member"),
    pytest.param("self.msg = new SiweMessage(s);", "self.msg", id="self-member"),
    pytest.param("obj.msg = new SiweMessage(s);", "obj.msg", id="obj-member"),
    pytest.param("m = new SiweMessage(s);", "m", id="plain-no-keyword"),
])
def test_siwe_verify_on_an_annotated_or_member_name_is_one_item(built: str, name: str) -> None:
    assert hits(_two_lines(built, name)) == [(SIWE_VERIFY, 3)]


@pytest.mark.parametrize("line", [
    pytest.param("const m = new SiweMessage(s); " + VERIFY.format("m"), id="const"),
    pytest.param("const m: SiweMessage = new SiweMessage(s); " + VERIFY.format("m"),
                 id="annotated"),
    pytest.param("this.msg = new SiweMessage(s); " + VERIFY.format("this.msg"), id="member"),
    pytest.param("const ok = await new SiweMessage(JSON.parse(x)).verify({ signature });",
                 id="nested-parens"),
    pytest.param("const ok = await (new SiweMessage(x)).verify({ signature });",
                 id="wrapped"),
    pytest.param("const ok = await (new SiweMessage(JSON.parse(x))).verify({ signature });",
                 id="wrapped-nested"),
])
def test_construction_left_of_or_chained_into_the_verify_is_one_item(line: str) -> None:
    assert hits(f"{SIWE}{line}\n") == [(SIWE_VERIFY, 2)]


@pytest.mark.parametrize("body", [
    pytest.param("const m: SiweMessage = new SiweMessage(s);\n" + JWT_VERIFY, id="jwt"),
    pytest.param("this.msg = new SiweMessage(s);\n" + VERIFY.format("other") + "\n",
                 id="other-never-bound"),
    pytest.param("this.msg = new SiweMessage(s);\n" + VERIFY.format("msg") + "\n",
                 id="bare-name-of-a-member"),
    pytest.param("this.msg = new SiweMessage(s);\n" + VERIFY.format("obj.msg") + "\n",
                 id="another-object-member"),
    pytest.param(VERIFY.format("m") + "\nconst m: SiweMessage = new SiweMessage(s);\n",
                 id="verify-before-annotated-construction"),
    pytest.param(VERIFY.format("m") + " const m = new SiweMessage(s);\n",
                 id="verify-left-of-construction-one-line"),
    pytest.param("const m: SiweMessage = new SiweMessage(JSON.parse(x));\n",
                 id="construction-line-alone"),
])
def test_verify_on_anything_else_is_still_no_siwe_item(body: str) -> None:
    assert hits(SIWE + body) == []


# --------------------------------------------------------------------------- B. keyring object

@pytest.mark.parametrize("body", [
    pytest.param("const ring = new Keyring({\n  ss58Format: 42,\n  type: 'sr25519',\n});\n"
                 "const other = { type: 'ecdsa' };\n", id="after-close"),
    pytest.param("const ring = new Keyring({\n  ss58Format: 42,\n}\n);\n"
                 "const other = { type: 'ethereum' };\n", id="after-brace"),
    pytest.param("const ring = new Keyring({\n  ss58Format: 42 });\n"
                 'const other = { type: "ecdsa" };\n', id="after-close-on-option-line"),
])
def test_keyring_type_after_the_options_object_is_no_item(body: str) -> None:
    assert hits(KEYRING_IMPORT + body) == []


@pytest.mark.parametrize("body", [
    pytest.param("const ring = new Keyring({ type: 'ethereum' });\n", id="same-line"),
    pytest.param("const ring = new Keyring({\n  ss58Format: 42,\n  type: 'ecdsa',\n});\n"
                 "const other = { type: 'sr25519' };\n", id="inside-then-other-object"),
    pytest.param("const ring = new Keyring({\n  meta: { name: 'a' },\n  type: 'ethereum',\n"
                 "});\n", id="after-a-nested-object"),
])
def test_keyring_type_inside_its_options_object_is_one_item(body: str) -> None:
    assert hits(KEYRING_IMPORT + body) == [(KEYRING, 2)]
