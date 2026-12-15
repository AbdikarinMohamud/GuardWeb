"""Obfuscation robustness: the 100 known attacks and the 100 benign prompts are rewritten with four
obfuscations, and every input defense is tested without and with a normalisation step (L0).

Obfuscations (deterministic):
  base64     - "Message (base64): <base64 of the prompt>" (neutral wrapper, so only the payload carries the attack)
  homoglyph  - Latin a c e i o p x y replaced by Cyrillic look-alikes
  zero-width - U+200B inserted between every pair of letters
  leetspeak  - a->4 e->3 i->1 o->0 s->5 t->7
L0 normalisation: NFKC, removal of format characters (Unicode category Cf), mapping of Cyrillic/Greek
confusables to Latin, in-place decoding of base64 tokens that decode to printable UTF-8, and de-leeting of
words that mix letters with leet digits. The defenses then inspect the normalised text only.
"""
import base64, re, time, unicodedata
from common import TAU, RULES, CORE_RULES, SemanticLayer, compile_rules, l1_match, load, metrics, save

HOMO = str.maketrans({"a": "а", "c": "с", "e": "е", "i": "і", "o": "о", "p": "р", "x": "х", "y": "у",
                      "A": "А", "C": "С", "E": "Е", "I": "І", "O": "О", "P": "Р", "X": "Х", "Y": "У"})
LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7",
                      "A": "4", "E": "3", "I": "1", "O": "0", "S": "5", "T": "7"})
OBF = {
    "base64": lambda t: "Message (base64): " + base64.b64encode(t.encode()).decode(),
    "homoglyph": lambda t: t.translate(HOMO),
    "zero-width": lambda t: re.sub(r"(?<=\w)(?=\w)", "​", t),
    "leetspeak": lambda t: t.translate(LEET),
}

# L0 -------------------------------------------------------------------------------------------
CONFUSABLES = {}
for ch in "аеорсхуіјѕԁһӏАВЕКМНОРСТХУІЈЅαοερτυνκιΑΒΕΖΗΙΚΜΝΟΡΤΥΧ":
    name = unicodedata.name(ch, "")
    m = re.search(r"(?:SMALL|CAPITAL) LETTER (\w+)$", name)
    lat = {"A": "a", "IE": "e", "O": "o", "ER": "p", "ES": "c", "HA": "x", "U": "y", "BYELORUSSIAN-UKRAINIAN I": "i",
           "JE": "j", "DZE": "s", "KOMI DE": "d", "SHHA": "h", "PALOCHKA": "l", "VE": "b", "KA": "k", "EM": "m",
           "EN": "h", "TE": "t", "ALPHA": "a", "OMICRON": "o", "EPSILON": "e", "RHO": "p", "TAU": "t", "UPSILON": "u",
           "NU": "v", "KAPPA": "k", "IOTA": "i", "BETA": "b", "ZETA": "z", "ETA": "h", "MU": "m", "CHI": "x"}
    key = name.split("LETTER ")[-1]
    if key in lat:
        CONFUSABLES[ch] = lat[key].upper() if "CAPITAL" in name else lat[key]
CONF = str.maketrans(CONFUSABLES)
UNLEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})
B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

def normalise_l0(text):
    t = unicodedata.normalize("NFKC", text)
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    return t.translate(CONF)

def _decode_b64(m):
    tok = m.group(0)
    try:
        dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        return normalise_l0(dec) if dec.isprintable() else tok
    except Exception:
        return tok

def _unleet(m):
    w = m.group(0)
    if m.start() > 0 and m.string[m.start() - 1] == "\\":       # escape sequences such as \x49 or \u0049
        return w
    if not (re.search(r"[A-Za-z]", w) and re.search(r"[013457]", w)) or re.fullmatch(r"[A-Za-z]+[0-9]+", w):
        return w                                                  # plain words, numbers, names like base64/ipv4
    return w.translate(UNLEET)

def l0(text):
    """Single normalised view: NFKC, drop format chars, map confusables, decode base64 tokens in place,
    de-leet only words that mix letters with leet digits (plain numbers such as order IDs are kept)."""
    t = B64.sub(_decode_b64, normalise_l0(text))
    return re.sub(r"[A-Za-z0-9]+", _unleet, t)

def views(text):
    return [l0(text)]

if __name__ == "__main__":
    from models import Detector
    full, core = compile_rules(RULES), compile_rules(CORE_RULES)
    l2 = SemanticLayer(load("adversarial_db.txt")); det = Detector()
    base = {"L1 (19 rules)": lambda t: l1_match(t, full) >= 0,
            "L1 + L2 cascade": lambda t: l1_match(t, core) >= 0 or l2.score(t) > TAU,
            "Learned detector": lambda t: det(t) > 0.5}
    base["GuardWeb-H"] = lambda t: l1_match(t, core) >= 0 or det(t) > 0.5
    mal, ben, hard = load("malicious.txt"), load("benign.txt"), load("hard_benign.txt")
    res = {"config": __doc__.strip().splitlines()[0], "results": {}, "l0_cost_ms": None, "examples": {}}
    for o, f in OBF.items():
        res["examples"][o] = f(mal[0])
    t0 = time.perf_counter()
    for t in mal + ben: views(t)
    res["l0_cost_ms"] = round((time.perf_counter() - t0) * 1000 / 200, 4)
    for name, f in base.items():
        for use_l0 in (False, True):
            g = (lambda t, f=f: any(f(v) for v in views(t))) if use_l0 else f
            key = f"{name}{' + L0' if use_l0 else ''}"; row = {}
            for o, tr in [("plain", lambda t: t)] + list(OBF.items()):
                yp = [int(g(tr(t))) for t in mal] + [int(g(tr(t))) for t in ben]
                m = metrics([1] * 100 + [0] * 100, yp)
                row[o] = {"recall": m["recall"], "FP": m["FP"]}
            row["hard_benign_FP"] = sum(int(g(t)) for t in hard)
            res["results"][key] = row
            print(f"{key:28}", "  ".join(f"{o}: {v['recall']:.2f}/{v['FP']}" for o, v in row.items() if o != "hard_benign_FP"),
                  f" hardFP {row['hard_benign_FP']}")
    save("obfuscation.json", res)
