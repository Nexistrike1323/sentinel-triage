from pydantic import BaseModel, Field


class Settings(BaseModel):
    project_name: str = "SentinelTriage"
    runbooks_dir: str = "data/runbooks"
    chroma_dir: str = "data/chroma_db"
    embed_model: str = "BAAI/bge-small-en-v1.5"
    reranker_model: str = "BAAI/bge-reranker-base"
    rrf_k: int = Field(default=60, description="Reciprocal Rank Fusion smoothing constant")
    top_k_retrieval: int = 2
    max_critic_retries: int = 2


settings = Settings()

