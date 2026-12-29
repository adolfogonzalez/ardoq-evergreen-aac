"""The named AI products of AWS, Azure, GCP and OCI (ADR 0030)."""

import unittest
from typing import Any, Dict, Optional

from ardoq_sync.architecture import ai_products
from ardoq_sync.architecture.technology_products import (
    SHAPE_LEVELS,
    classify_technology_product,
)


def resource(source: str, resource_type: str, depth: int = 2, **extra: Any) -> Dict[str, Any]:
    return {"source": source, "resource_type": resource_type, "depth": depth, "extra_fields": extra}


def name_of(record: Dict[str, Any]) -> Optional[str]:
    product = classify_technology_product(record)
    return product.display_name if product else None


class TestAiProducts(unittest.TestCase):
    def test_every_named_ai_product(self) -> None:
        for source, resource_type, kind, expected in (
            ("AWS", "AWS-Bedrock-Agent", None, "Amazon Bedrock Agent"),
            ("AWS", "AWS::Bedrock::Guardrail", None, "Amazon Bedrock Guardrail"),
            ("AWS", "AWS-Bedrock-KnowledgeBase", None, "Amazon Bedrock Knowledge Base"),
            ("AWS", "AWS-SageMaker-Endpoint", None, "Amazon SageMaker Endpoint"),
            ("Azure", "microsoft.cognitiveservices/accounts", "OpenAI", "Azure OpenAI Service"),
            ("Azure", "Microsoft.CognitiveServices/accounts", "AIServices", "Azure AI Services"),
            (
                "Azure",
                "Microsoft.MachineLearningServices/workspaces",
                None,
                "Azure Machine Learning Workspace",
            ),
            ("Azure", "microsoft.search/searchservices", None, "Azure AI Search"),
            ("GCP", "aiplatform.googleapis.com/Endpoint", None, "Vertex AI Endpoint"),
            ("GCP", "aiplatform.googleapis.com/Model", None, "Vertex AI Model"),
            (
                "GCP",
                "aiplatform.googleapis.com/ReasoningEngine",
                None,
                "Vertex AI Reasoning Engine",
            ),
            ("OCI", "GenAiAgent", None, "OCI Generative AI Agent"),
            ("OCI", "GenAiAgentKnowledgeBase", None, "OCI Generative AI Knowledge Base"),
            ("OCI", "GenerativeAiEndpoint", None, "OCI Generative AI Endpoint"),
            ("OCI", "GenerativeAiModel", None, "OCI Generative AI Model"),
            ("OCI", "DataScienceModelDeployment", None, "OCI Data Science Model Deployment"),
            ("OCI", "DataScienceModel", None, "OCI Data Science Model"),
        ):
            with self.subTest(resource_type=resource_type, kind=kind):
                extra: Dict[str, Any] = {"kind": kind} if kind else {}
                product = classify_technology_product(resource(source, resource_type, **extra))
                assert product is not None
                self.assertEqual(product.display_name, expected)
                self.assertEqual(product.category, ai_products.AI_CATEGORY)
                self.assertTrue(product.product_id.startswith("product-"))

    def test_a_cognitive_account_of_another_kind_is_no_ai_product(self) -> None:
        for kind in ("TextAnalytics", "", None, 7):
            with self.subTest(kind=kind):
                product = classify_technology_product(
                    resource("Azure", "microsoft.cognitiveservices/accounts", kind=kind)
                )
                assert product is not None
                self.assertNotEqual(product.category, ai_products.AI_CATEGORY)

    def test_a_type_that_is_not_ai_keeps_its_own_product(self) -> None:
        self.assertEqual(name_of(resource("AWS", "AWS-S3-Bucket")), "Amazon S3 Bucket")
        self.assertIsNone(ai_products.ai_product("AWS", "aws-s3-bucket"))
        # Another source's record of the same type name is not that cloud's product.
        self.assertIsNone(ai_products.ai_product("GCP", "aws-bedrock-agent"))

    def test_a_group_of_ai_resources_is_not_an_instance(self) -> None:
        self.assertIsNone(name_of(resource("AWS", "AWS-Bedrock-Agent", depth=1)))

    def test_every_shape_is_one_the_classifier_draws(self) -> None:
        for product in ai_products.AI_PRODUCTS.values():
            self.assertIn(product.shape, SHAPE_LEVELS)

    def test_the_ai_resource_types_are_lower_case_and_include_the_account(self) -> None:
        keys = ai_products.AI_RESOURCE_TYPE_KEYS
        self.assertEqual(list(keys), sorted({key.lower() for key in keys}))
        self.assertIn(ai_products.AZURE_COGNITIVE_ACCOUNT, keys)
        self.assertEqual(len(keys), 16)


if __name__ == "__main__":
    unittest.main()
