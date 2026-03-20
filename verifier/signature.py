from ecdsa import SigningKey, SECP256k1


def sign_data(root_hash):

    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.verifying_key

    signature = sk.sign(root_hash.encode())
    private_key = sk.to_string().hex()

    return {
        "signature": signature.hex(),
        "public_key": vk.to_string().hex(),
        "private_key": private_key,
    }