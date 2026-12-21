from collections import Counter, deque
import boto3
from botocore.exceptions import BotoCoreError, ClientError


class SystemHealthMonitor:
    """Tracks API response times, usage, Bedrock failures, and app errors with optional CloudWatch publishing."""

    def __init__(self, namespace="ScamSathiAI", enabled=False, region="ap-south-1"):
        self.namespace = namespace
        self.enabled = enabled
        self.region = region
        self.latencies_ms = deque(maxlen=200)
        self.endpoint_counts = Counter()
        self.total_requests = 0
        self.bedrock_calls = 0
        self.bedrock_failures = 0
        self.app_errors = 0

    def reset(self):
        self.latencies_ms.clear()
        self.endpoint_counts.clear()
        self.total_requests = 0
        self.bedrock_calls = 0
        self.bedrock_failures = 0
        self.app_errors = 0

    def record_request(self, path, elapsed_ms):
        self.total_requests += 1
        self.endpoint_counts[path] += 1
        self.latencies_ms.append(round(elapsed_ms, 2))
        if self.enabled:
            self._put_metric("ResponseTimeMs", elapsed_ms, "Milliseconds", dimensions=[{"Name": "Endpoint", "Value": path[:128]}])
            self._put_metric("RequestCount", 1, "Count")

    def record_bedrock_call(self, failed=False):
        self.bedrock_calls += 1
        if failed:
            self.bedrock_failures += 1
            if self.enabled:
                self._put_metric("BedrockFailures", 1, "Count")

    def record_error(self):
        self.app_errors += 1
        if self.enabled:
            self._put_metric("ApplicationErrors", 1, "Count")

    def _put_metric(self, name, value, unit, dimensions=None):
        try:
            metric = {"MetricName": name, "Value": float(value), "Unit": unit}
            if dimensions:
                metric["Dimensions"] = dimensions
            boto3.client("cloudwatch", region_name=self.region).put_metric_data(
                Namespace=self.namespace,
                MetricData=[metric],
            )
        except (BotoCoreError, ClientError):
            pass

    def snapshot(self):
        count = len(self.latencies_ms)
        avg_ms = round(sum(self.latencies_ms) / count, 2) if count else 0.0
        max_ms = round(max(self.latencies_ms), 2) if count else 0.0
        return {
            "cloudwatch_enabled": self.enabled,
            "cloudwatch_namespace": self.namespace,
            "total_requests": self.total_requests,
            "avg_response_ms": avg_ms,
            "max_response_ms": max_ms,
            "bedrock_calls": self.bedrock_calls,
            "bedrock_failures": self.bedrock_failures,
            "app_errors": self.app_errors,
            "top_endpoints": self.endpoint_counts.most_common(5),
        }
