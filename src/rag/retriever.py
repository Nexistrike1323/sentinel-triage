import os
from pathlib import Path
from typing import List, Dict, Any

import chromadb
from llama_index.core import SimpleDirectoryReader, StorageContext, VectorStoreIndex
from llama_index.core.node_parser import SentenceSplitter
from llama_index.core.schema import TextNode
from llama_index.embeddings.huggingface import HuggingFaceEmbedding
from llama_index.vector_stores.chroma import ChromaVectorStore
from rank_bm25 import BM25Okapi
from sentence_transformers import CrossEncoder

class HybridRunbookRetriever:
    """
    Production-grade Hybrid Retriever combining:
    1. Dense Vector Search (ChromaDB + BAAI/bge-small-en-v1.5)
    2. Sparse Keyword Search (BM25Okapi for exact error codes & service names)
    3. Reciprocal Rank Fusion (RRF) + Cross-Encoder Reranking (BAAI/bge-reranker-base)
    """

    def __init__(
        self,
        runbooks_dir: str = "data/runbooks",
        chroma_dir: str = "data/chroma_db",
        embed_model_name: str = "BAAI/bge-small-en-v1.5",
        reranker_model_name: str = "BAAI/bge-reranker-base",
    ):
        self.runbooks_dir = runbooks_dir
        self.chroma_dir = chroma_dir

        self.embed_model = HuggingFaceEmbedding(model_name=embed_model_name)
        self.reranker = CrossEncoder(reranker_model_name)

        self.nodes: List[TextNode] = self._load_and_chunk_documents()
        self.vector_index = self._build_vector_index()
        self.bm25 = self._build_bm25_index()

    def _load_and_chunk_documents(self) -> List[TextNode]:
        documents = SimpleDirectoryReader(self.runbooks_dir).load_data()
        splitter = SentenceSplitter(chunk_size=512, chunk_overlap=64)
        nodes = splitter.get_nodes_from_documents(documents)
        for node in nodes:
            file_name = Path(node.metadata.get("file_name", "unknown.md")).stem
            node.metadata["doc_id"] = file_name
        return nodes

    def _build_vector_index(self) -> VectorStoreIndex:
        os.makedirs(self.chroma_dir, exist_ok=True)
        chroma_client = chromadb.PersistentClient(path=self.chroma_dir)
        collection = chroma_client.get_or_create_collection("sentinel_runbooks")
        vector_store = ChromaVectorStore(chroma_collection=collection)
        storage_context = StorageContext.from_defaults(vector_store=vector_store)

        if collection.count() == 0:
            return VectorStoreIndex(
                self.nodes,
                storage_context=storage_context,
                embed_model=self.embed_model,
            )
        return VectorStoreIndex.from_vector_store(
            vector_store=vector_store,
            embed_model=self.embed_model,
        )

    def _build_bm25_index(self) -> BM25Okapi:
        tokenized_corpus = [node.get_content().lower().split() for node in self.nodes]
        return BM25Okapi(tokenized_corpus)

    def retrieve(self, query: str, top_k: int = 2) -> List[Dict[str, Any]]:
        vector_retriever = self.vector_index.as_retriever(similarity_top_k=4)
        vector_hits = vector_retriever.retrieve(query)

        tokenized_query = query.lower().split()
        bm25_scores = self.bm25.get_scores(tokenized_query)
        bm25_ranked_indices = sorted(
            range(len(bm25_scores)), key=lambda i: bm25_scores[i], reverse=True
        )[:4]

        rrf_scores: Dict[str, float] = {}
        node_lookup: Dict[str, TextNode] = {}

        for rank, hit in enumerate(vector_hits):
            doc_id = hit.node.metadata.get("doc_id", hit.node.node_id)
            node_lookup[doc_id] = hit.node
            rrf_scores[doc_id] = rrf_scores.get(doc_id, 0.0) + 1.0 / (60 + rank + 1)

        for rank, idx in enumerate(bm25_ranked_indices):
            node = self.nodes[idx]
            doc_id = node.metadata.get("doc_id", node.node_id)
            node_lookup[doc_id] = node
            rrf_scores[doc_id] = rrf_scores.get(doc_id, 0.0) + 1.0 / (60 + rank + 1)

        fused_nodes = [
            node_lookup[doc_id]
            for doc_id in sorted(rrf_scores, key=rrf_scores.get, reverse=True)
        ]

        if not fused_nodes:
            return []

        pairs = [[query, n.get_content()] for n in fused_nodes]
        rerank_scores = self.reranker.predict(pairs)

        reranked = sorted(
            zip(fused_nodes, rerank_scores), key=lambda x: x[1], reverse=True
        )[:top_k]

        return [
            {
                "doc_id": node.metadata.get("doc_id"),
                "rerank_score": round(float(score), 4),
                "content": node.get_content(),
            }
            for node, score in reranked
        ]
