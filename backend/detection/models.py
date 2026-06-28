"""Shared data models for detection results"""
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class OWASPCategory(str, Enum):
    LLM01 = "LLM01:PromptInjection"
    LLM02 = "LLM02:SensitiveInfoDisclosure"
    LLM03 = "LLM03:SupplyChainRisk"
    LLM04 = "LLM04:DataModelPoisoning"
    LLM05 = "LLM05:ImproperOutputHandling"
    LLM06 = "LLM06:ExcessiveAgency"
    LLM07 = "LLM07:SystemPromptLeakage"
    LLM08 = "LLM08:VectorEmbeddingWeaknesses"
    LLM09 = "LLM09:Misinformation"
    LLM10 = "LLM10:UnboundedResourceConsumption"


class ATLASTechnique(str, Enum):
    AML_T0051 = "AML.T0051:LLMPromptInjection"
    AML_T0054 = "AML.T0054:LLMJailbreak"
    AML_T0056 = "AML.T0056:LLMMetaPromptExtraction"
    AML_T0048 = "AML.T0048:ExfiltrationViaMLInference"
    AML_T0040 = "AML.T0040:MLModelInferenceAPIAccess"
    AML_T0043 = "AML.T0043:CraftAdversarialData"


@dataclass
class DetectionResult:
    detector: str
    triggered: bool
    confidence: float = 0.0
    risk_contribution: float = 0.0
    owasp_category: Optional[OWASPCategory] = None
    atlas_technique: Optional[ATLASTechnique] = None
    details: dict = field(default_factory=dict)
    matched_pattern: Optional[str] = None
