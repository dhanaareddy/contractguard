"""Strict output schema shared by the LLM call and the public API."""
from typing import List, Literal

from pydantic import BaseModel, Field

Severity = Literal["Low", "Medium", "High"]


class Flag(BaseModel):
    """One conflict between a contract clause and a playbook rule."""

    clause_ref: str = Field(description="Clause number or heading, e.g. '3. Liability'")
    contract_quote: str = Field(description="Verbatim excerpt from the contract")
    playbook_rule_id: str = Field(description="Playbook rule ID such as P-1")
    violation_explanation: str
    reasoning_trail: List[str] = Field(description="Ordered hops: definition -> clause -> rule -> conclusion")
    severity: Severity
    replacement_language: str


class Report(BaseModel):
    summary: str
    overall_risk: Severity
    flags: List[Flag]
