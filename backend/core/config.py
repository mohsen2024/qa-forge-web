import os
from pydantic_settings import BaseSettings, SettingsConfigDict


class QAForgeSettings(BaseSettings):
    # LLM provider
    llm_provider: str   = "ollama"        # "ollama" | "openai" | "anthropic"
    llm_model:    str   = "mistral:7b"
    llm_base_url: str   = "http://localhost:11434"

    # API keys
    openai_api_key:    str = ""
    anthropic_api_key: str = ""

    # Paths
    output_dir:  str = "./output"
    upload_dir:  str = "./uploads"

    # General
    log_level:   str = "INFO"
    max_workers: int = 4
    database_url: str = "sqlite:///./qaforge.db"

    # FIX-ISSUE-2: LLM timeout & retry config (was hard-coded to 120 s / 0 retries)
    llm_timeout:     float = 900.0   # seconds per LLM call
    llm_max_retries: int   = 2       # retries on timeout/connection error
    llm_retry_delay: float = 5.0     # initial back-off delay in seconds

    # FIX-BUG-6: Packet cap (was hard-coded to 1 000)
    max_pcap_packets: int = 50_000

    # Log Anomaly Detector — previously accessed via getattr() fallback
    log_cluster_window_s:    float = 5.0    # seconds: time-window for incident clustering
    max_raw_anomalies:       int   = 100    # max raw anomaly rows returned in API response
    max_log_file_mb:         int   = 200    # reject / chunk logs larger than this (MB)
    max_anomalies_per_file:  int   = 500    # max anomalies extracted per individual file

    # FIX-ISSUE-6: Upload size limit
    max_upload_mb: int = 500

    # FIX-BUG-1 / FIX-IMP-4: Task store TTL and concurrency cap
    task_ttl_s:        int = 3600   # seconds before completed tasks are evicted
    max_active_tasks:  int = 5      # concurrent expert-audit tasks allowed

    model_config = SettingsConfigDict(env_file=".env", env_prefix="QAF_")


settings = QAForgeSettings()
