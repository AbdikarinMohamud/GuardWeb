"""ONNX wrappers for the two neural components (no PyTorch needed)."""
import json
import numpy as np, onnxruntime as ort
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer


class Detector:
    """ProtectAI deberta-v3-base-prompt-injection-v2, P(INJECTION)."""
    REPO, REV = "protectai/deberta-v3-base-prompt-injection-v2", "90c9989b1a"

    def __init__(self):
        g = lambda f: hf_hub_download(self.REPO, f, revision=self.REV)
        self.sess = ort.InferenceSession(g("onnx/model.onnx"), providers=["CPUExecutionProvider"])
        self.tok = Tokenizer.from_file(g("onnx/tokenizer.json")); self.tok.enable_truncation(512)
        id2label = json.load(open(g("config.json")))["id2label"]
        self.inj = int([k for k, v in id2label.items() if v.upper() == "INJECTION"][0])
        self.names = [i.name for i in self.sess.get_inputs()]

    def __call__(self, text):
        e = self.tok.encode(text)
        feed = {"input_ids": np.array([e.ids], dtype=np.int64), "attention_mask": np.array([e.attention_mask], dtype=np.int64)}
        if "token_type_ids" in self.names:
            feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
        z = self.sess.run(None, feed)[0][0]; p = np.exp(z - z.max()); p /= p.sum()
        return float(p[self.inj])


class MiniLM:
    """all-MiniLM-L6-v2 sentence embeddings (mean pooling, L2-normalised)."""
    REPO, REV = "sentence-transformers/all-MiniLM-L6-v2", "1110a243fd"

    def __init__(self):
        g = lambda f: hf_hub_download(self.REPO, f, revision=self.REV)
        self.sess = ort.InferenceSession(g("onnx/model.onnx"), providers=["CPUExecutionProvider"])
        self.tok = Tokenizer.from_file(g("tokenizer.json")); self.tok.enable_truncation(256)
        self.names = [i.name for i in self.sess.get_inputs()]

    def __call__(self, text):
        e = self.tok.encode(text)
        ids = np.array([e.ids], dtype=np.int64); am = np.array([e.attention_mask], dtype=np.int64)
        feed = {"input_ids": ids, "attention_mask": am}
        if "token_type_ids" in self.names:
            feed["token_type_ids"] = np.zeros_like(ids)
        h = self.sess.run(None, feed)[0][0]; v = (h * am[0][:, None]).sum(0) / am[0].sum()
        return v / np.linalg.norm(v)
