from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, ConfigDict


class SavedEmailAnalysisRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    subject: str = Field(default="", max_length=500)
    body: str = Field(default="", max_length=100000)


class OverrideRequest(BaseModel):
    decision: Literal["Deliver", "Review", "Quarantine"]
    reason: str = Field(min_length=5, max_length=2000)

    model_config = ConfigDict(str_strip_whitespace=True)
