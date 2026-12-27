import hashlib


class Stream:
    def __init__(self, seed, label):
        self.seed = int(seed)
        self.label = str(label)
        self.counter = 0

    def _block(self):
        text = "%d:%s:%d" % (self.seed, self.label, self.counter)
        self.counter += 1
        return hashlib.sha256(text.encode("utf-8")).digest()

    def u32(self):
        return int.from_bytes(self._block()[:4], "big")

    def below(self, n):
        if n <= 0:
            raise ValueError("below() needs a positive bound")
        return self.u32() % n

    def choice(self, seq):
        items = list(seq)
        return items[self.below(len(items))]

    def sample(self, seq, k):
        pool = list(seq)
        if k > len(pool):
            raise ValueError("sample larger than population")
        chosen = []
        for _ in range(k):
            chosen.append(pool.pop(self.below(len(pool))))
        return chosen

    def hex(self, n):
        out = ""
        while len(out) < n:
            out += self._block().hex()
        return out[:n]

    def chance(self, num, den):
        return self.below(den) < num
