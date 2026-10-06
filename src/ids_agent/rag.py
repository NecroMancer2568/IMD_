import json
import pickle
import re
from pathlib import Path
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

class BM25:
    def __init__(self, docs, k1=1.5, b=0.75):
        self.docs = [self.tokenize(x) for x in docs]
        self.k1, self.b = k1, b
        self.avg = sum(map(len, self.docs)) / max(len(self.docs), 1)
        self.df = {}
        for d in self.docs:
            for t in set(d):
                self.df[t] = self.df.get(t, 0) + 1
        self.n = len(self.docs)

    @staticmethod
    def tokenize(s):
        return re.findall(r"[A-Za-z0-9_.$:/?=&%+\-]+", s.lower())

    def score(self, q, d):
        q = self.tokenize(q)
        dl = len(d)
        score = 0.0
        from math import log
        for term in q:
            f = d.count(term)
            if not f:
                continue
            idf = log(
                1 + (self.n - self.df.get(term, 0) + 0.5)
                / (self.df.get(term, 0) + 0.5)
            )
            score += idf * (
                f * (self.k1 + 1)
            ) / (
                f + self.k1 * (
                    1 - self.b + self.b * dl / max(self.avg, 1)
                )
            )
        return score

    def search(self, q, k):
        scores = [self.score(q, d) for d in self.docs]
        return np.argsort(scores)[::-1][:k].tolist()

class HybridRAG:
    def __init__(self, rules, top_k=5, rrf_k=60, embedding_model=None):
        self.rules = rules
        self.top_k = top_k
        self.rrf_k = rrf_k
        self.texts = [self._text(r) for r in rules]
        self.bm25 = BM25(self.texts)
        self.encoder = None
        self.emb = None

        try:
            from sentence_transformers import SentenceTransformer
            model_name = embedding_model or "sentence-transformers/all-MiniLM-L6-v2"
            self.encoder = SentenceTransformer(model_name)
            self.emb = self.encoder.encode(
                self.texts,
                normalize_embeddings=True,
                show_progress_bar=True,
            )
        except Exception as exc:
            print("[WARN] Dense transformer unavailable:", exc)
            print("[WARN] Using TF-IDF as local dense fallback.")
            self.vectorizer = TfidfVectorizer(
                ngram_range=(1, 2), min_df=1
            )
            self.emb = self.vectorizer.fit_transform(self.texts)

    @staticmethod
    def _text(r):
        return " ".join([
            r.get("raw", ""),
            r.get("action", ""),
            r.get("protocol", ""),
            json.dumps(r.get("options", {}), sort_keys=True),
        ])

    def retrieve(self, query, k=None):
        # No rules loaded — nothing to retrieve.
        if not self.rules:
            return []

        k = k or self.top_k
        candidate_k = max(k * 4, 20)

        bm = self.bm25.search(query, candidate_k)

        if self.encoder:
            q = self.encoder.encode(
                [query], normalize_embeddings=True
            )
            sims = np.asarray(q @ self.emb.T).ravel()
        else:
            q = self.vectorizer.transform([query])
            sims = cosine_similarity(q, self.emb).ravel()

        dense = np.argsort(sims)[::-1][:candidate_k].tolist()

        rank = {}
        for i, idx in enumerate(bm):
            rank[idx] = rank.get(idx, 0) + 1 / (self.rrf_k + i + 1)
        for i, idx in enumerate(dense):
            rank[idx] = rank.get(idx, 0) + 1 / (self.rrf_k + i + 1)

        selected = sorted(
            rank, key=rank.get, reverse=True
        )[:k]

        return [
            {
                "rank": i + 1,
                "rrf_score": rank[idx],
                "rule": self.rules[idx],
            }
            for i, idx in enumerate(selected)
        ]

    def save(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(self, f)

    @classmethod
    def load(cls, path):
        with open(path, "rb") as f:
            return pickle.load(f)
