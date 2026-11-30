from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str = Field(..., examples=["healthy"])
    app_name: str = Field(..., examples=["OFFERtrust"])
    environment: str = Field(..., examples=["development"])
    version: str = Field(..., examples=["1.0.0"])
    timestamp: datetime
    database: str = Field(..., examples=["connected"])
    details: dict[str, Any] | None = None
