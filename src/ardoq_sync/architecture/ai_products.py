"""The AI products of the four clouds, by the resource type each connector writes
(ADR 0030).

The technology product classifier consults this table before its own, so an AI
resource that is present is named whether or not anything asked to discover it.
An Azure Cognitive Services account is an AI product only when its ``kind`` says
so. Nothing here reads configuration or the network.
"""

from typing import Mapping, NamedTuple, Optional, Tuple

AI_CATEGORY = "AI"
# The C4 shapes of the technology product classifier, by their names there.
_CONTAINER = "Container"
_DATA = "ContainerDb"
_COMPONENT = "Component"


class AiProduct(NamedTuple):
    product_id: str
    display_name: str
    category: str
    shape: str


def _product(product_id: str, display_name: str, shape: str = _CONTAINER) -> AiProduct:
    return AiProduct(product_id, display_name, AI_CATEGORY, shape)


AZURE_COGNITIVE_ACCOUNT = "microsoft.cognitiveservices/accounts"
# An account's kind, lower-cased, to the product it is.
_AZURE_ACCOUNT_KINDS: Mapping[str, AiProduct] = {
    "openai": _product("product-azure-openai-service", "Azure OpenAI Service"),
    "aiservices": _product("product-azure-ai-services", "Azure AI Services"),
}

# (source, resource type as the classifier keys it) -> product.
AI_PRODUCTS: Mapping[Tuple[str, str], AiProduct] = {
    ("AWS", "aws-bedrock-agent"): _product("product-aws-bedrock-agent", "Amazon Bedrock Agent"),
    ("AWS", "aws-bedrock-guardrail"): _product(
        "product-aws-bedrock-guardrail", "Amazon Bedrock Guardrail", _COMPONENT
    ),
    ("AWS", "aws-bedrock-knowledgebase"): _product(
        "product-aws-bedrock-knowledge-base", "Amazon Bedrock Knowledge Base", _DATA
    ),
    ("AWS", "aws-sagemaker-endpoint"): _product(
        "product-aws-sagemaker-endpoint", "Amazon SageMaker Endpoint"
    ),
    ("Azure", "microsoft.machinelearningservices/workspaces"): _product(
        "product-azure-machine-learning-workspace", "Azure Machine Learning Workspace"
    ),
    ("Azure", "microsoft.search/searchservices"): _product(
        "product-azure-ai-search", "Azure AI Search", _DATA
    ),
    ("GCP", "aiplatform.googleapis.com/endpoint"): _product(
        "product-gcp-vertex-ai-endpoint", "Vertex AI Endpoint"
    ),
    ("GCP", "aiplatform.googleapis.com/model"): _product(
        "product-gcp-vertex-ai-model", "Vertex AI Model", _COMPONENT
    ),
    ("GCP", "aiplatform.googleapis.com/reasoningengine"): _product(
        "product-gcp-vertex-ai-reasoning-engine", "Vertex AI Reasoning Engine"
    ),
    # The type names OCI Resource Search lists. A Generative AI model is one the
    # tenancy made: Oracle's own are not resources of a tenancy.
    ("OCI", "genaiagent"): _product("product-oci-generative-ai-agent", "OCI Generative AI Agent"),
    ("OCI", "genaiagentknowledgebase"): _product(
        "product-oci-generative-ai-knowledge-base", "OCI Generative AI Knowledge Base", _DATA
    ),
    ("OCI", "generativeaiendpoint"): _product(
        "product-oci-generative-ai-endpoint", "OCI Generative AI Endpoint"
    ),
    ("OCI", "generativeaimodel"): _product(
        "product-oci-generative-ai-model", "OCI Generative AI Model", _COMPONENT
    ),
    ("OCI", "datasciencemodeldeployment"): _product(
        "product-oci-data-science-model-deployment", "OCI Data Science Model Deployment"
    ),
    ("OCI", "datasciencemodel"): _product(
        "product-oci-data-science-model", "OCI Data Science Model", _COMPONENT
    ),
}

# Every resource type, as the classifier keys it, that may be AI. A Cognitive
# Services account is AI only when its kind is one of AZURE_AI_ACCOUNT_KINDS, which
# the canonical model reads from the account's attributes.
AZURE_AI_ACCOUNT_KINDS: Tuple[str, ...] = tuple(sorted(_AZURE_ACCOUNT_KINDS))
AI_RESOURCE_TYPE_KEYS: Tuple[str, ...] = tuple(
    sorted({key for _, key in AI_PRODUCTS} | {AZURE_COGNITIVE_ACCOUNT})
)


def ai_product(source: str, type_key: str, kind: object = None) -> Optional[AiProduct]:
    """The AI product a resource of ``type_key`` from ``source`` is, or None.
    ``kind`` is an Azure resource's kind."""
    if source == "Azure" and type_key == AZURE_COGNITIVE_ACCOUNT:
        return _AZURE_ACCOUNT_KINDS.get(kind.strip().lower()) if isinstance(kind, str) else None
    return AI_PRODUCTS.get((source, type_key))
