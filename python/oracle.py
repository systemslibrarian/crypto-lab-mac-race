"""Public home-practice oracle and fixture adapter for MAC Race.

The factories are the same ones used by run_game.py. AES comes from the
cryptography package; this adapter does not reimplement any primitive.
"""

from labkit import mac_primitives as MP
from labkit import primitives as P
from labkit.mac_race import EXERCISES


def create_game(reference, variant="weak"):
    """Create a fresh game with its private keys and exact query budget."""
    reference = reference.upper()
    if reference not in EXERCISES:
        raise ValueError("Choose RAW, CMAC, M1 through M6, or A1 through A8.")
    return EXERCISES[reference][2](variant)


def fixture_output(case):
    """Evaluate one deterministic public fixture through the kit primitives."""
    h = bytes.fromhex
    operation = case["op"]
    key = h(case.get("key", ""))
    message = h(case.get("message", ""))
    if operation == "aes_ecb":
        return b"".join(P.aes_encrypt(key, block) for block in P.split_blocks(message))
    if operation == "raw_cbc_mac":
        return MP.raw_cbc_mac(key, message)
    if operation == "cmac":
        return MP.cmac(key, message)
    if operation == "hmac_sha256":
        return P.hmac_sha256(key, message)
    if operation == "sha256":
        return P.sha256(message)
    if operation == "dcm_v1":
        return P.dcm_v1_encrypt(key, h(case["x0"]), message)
    if operation == "dcm_v2":
        return P.dcm_v2_encrypt(key, h(case["x0"]), case["spi"], case["seq"], message)
    raise ValueError(f"Unsupported MAC Race fixture operation {operation!r}.")


def fixture_game_outputs(reference, queries, answer):
    """Run public fixture calls through the actual game adapter and verifier."""
    game = create_game(reference)
    outputs = [game.call(method, argument) for method, argument in queries]
    return {"outputs": outputs, "outcome": game.finish(answer), "counted": game.counted}
