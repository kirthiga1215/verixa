import hashlib

def generate_merkle_root(hashes):

    if not hashes:
        return None

    while len(hashes) > 1:

        temp = []

        for i in range(0, len(hashes), 2):

            left = hashes[i]

            if i + 1 < len(hashes):
                right = hashes[i + 1]
            else:
                right = left

            combined = left + right

            new_hash = hashlib.sha256(combined.encode()).hexdigest()

            temp.append(new_hash)

        hashes = temp

    return hashes[0]