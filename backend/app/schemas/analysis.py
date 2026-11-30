from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class EmailAnalysisRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    subject: str = Field(
        default="",
        max_length=500,
        description="Email subject line",
    )
    body: str = Field(
        default="",
        max_length=100_000,
        description="Email body text",
    )


class URLAnalysisRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    url: str = Field(
        min_length=1,
        max_length=4_096,
        description="URL to inspect",
    )


class EmailAnalysisResponse(BaseModel):
    model_score: float
    score_type: str
    recommendation: Literal["Deliver", "Review", "Quarantine"]
    text_model_score: float
    url_signals: dict[str, Any]
    thresholds: dict[str, Any]
    fingerprint: str
    model_metadata: dict[str, Any]
    positive_class_description: str
    content_saved: bool


class URLAnalysisResponse(BaseModel):
    url: str
    hostname: str
    registered_domain: str | None
    domain_score: float | None
    recommendation: Literal["Deliver", "Review", "Quarantine"]
    features: dict[str, Any]
    is_ip_host: bool
    score_type: str
    inspection_mode: str
    website_visited: bool
    redirects_followed: bool
