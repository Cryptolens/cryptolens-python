import json
import unittest
from unittest.mock import patch

from licensing.internal import HelperMethods
from licensing.methods import AI


class AIUsageAnalyticsTests(unittest.TestCase):

    def _assert_usage_analytics_call(self, call, expected_endpoint, expected_field, expected_params):
        original_send_request = HelperMethods.send_request
        captured = {}

        def fake_send_request(endpoint, params):
            captured["endpoint"] = endpoint
            captured["params"] = params
            return json.dumps({
                "result": 0,
                "message": None,
                expected_field: [{"id": 1}]
            })

        try:
            HelperMethods.send_request = fake_send_request
            result = call()
        finally:
            HelperMethods.send_request = original_send_request

        self.assertEqual(result, ([{"id": 1}], ""))
        self.assertEqual(captured["endpoint"], expected_endpoint)

        for key, value in expected_params.items():
            self.assertEqual(captured["params"][key], value)

    def test_get_daily_aggregates(self):
        self._assert_usage_analytics_call(
            lambda: AI.get_daily_aggregates(
                token="token",
                product_id=123,
                limit=25,
                starting_after=10,
                ending_before=20,
                start="2026-05-01",
                end="2026-05-31"
            ),
            "ai/GetDailyAggregates",
            "aggregates",
            {
                "token": "token",
                "ProductId": 123,
                "Limit": 25,
                "StartingAfter": 10,
                "EndingBefore": 20,
                "Start": "2026-05-01",
                "End": "2026-05-31"
            })

    def test_get_daily_country_aggregates(self):
        self._assert_usage_analytics_call(
            lambda: AI.get_daily_country_aggregates(
                token="token",
                product_id=123,
                country_code="SE"
            ),
            "ai/GetDailyCountryAggregates",
            "aggregates",
            {
                "token": "token",
                "ProductId": 123,
                "CountryCode": "SE"
            })

    def test_get_key_usage_summaries(self):
        self._assert_usage_analytics_call(
            lambda: AI.get_key_usage_summaries(
                token="token",
                product_id=123,
                key_id=456,
                key="AAAA-BBBB-CCCC-DDDD"
            ),
            "ai/GetKeyUsageSummaries",
            "summaries",
            {
                "token": "token",
                "ProductId": 123,
                "KeyId": 456,
                "Key": "AAAA-BBBB-CCCC-DDDD"
            })

    def test_get_key_devices(self):
        self._assert_usage_analytics_call(
            lambda: AI.get_key_devices(
                token="token",
                product_id=123,
                key_id=456,
                machine_code="MACHINE-1"
            ),
            "ai/GetKeyDevices",
            "devices",
            {
                "token": "token",
                "ProductId": 123,
                "KeyId": 456,
                "MachineCode": "MACHINE-1"
            })

    def test_get_license_activity_buckets(self):
        self._assert_usage_analytics_call(
            lambda: AI.get_license_activity_buckets(
                token="token",
                product_id=123,
                key_id=456,
                key="AAAA-BBBB-CCCC-DDDD",
                machine_code="MACHINE-1"
            ),
            "ai/GetLicenseActivityBuckets",
            "buckets",
            {
                "token": "token",
                "ProductId": 123,
                "KeyId": 456,
                "Key": "AAAA-BBBB-CCCC-DDDD",
                "MachineCode": "MACHINE-1"
            })

    @patch.object(HelperMethods, "send_request", return_value='{"result": 0}')
    def test_floating_capacity_minimum_without_mode(self, send_request):
        for minimum in (0, 90, 110):
            with self.subTest(minimum=minimum):
                AI.get_floating_capacity_licenses(
                    "token", 123, 1800, min_utilization_percent=minimum)

                send_request.assert_called_with("ai/GetFloatingCapacityLicenses", {
                    "token": "token", "ProductId": 123, "IntervalStartUtc": 1800,
                    "MinUtilizationPercent": minimum, "Page": 1, "Limit": 100})

    @patch.object(HelperMethods, "send_request", return_value='{"result": 0}')
    def test_floating_capacity_minimum_with_explicit_mode(self, send_request):
        for mode in ("below", "exceeded"):
            with self.subTest(mode=mode):
                AI.get_floating_capacity_licenses(
                    "token", 123, 1800, mode, 2, 10, min_utilization_percent=90)

                send_request.assert_called_with("ai/GetFloatingCapacityLicenses", {
                    "token": "token", "ProductId": 123, "IntervalStartUtc": 1800,
                    "CapacityMode": mode, "MinUtilizationPercent": 90, "Page": 2, "Limit": 10})

    @patch.object(HelperMethods, "send_request", return_value='{"result": 0}')
    def test_reports_without_new_filters_keep_existing_requests(self, send_request):
        AI.get_floating_capacity_licenses("token", 123, 1800)
        send_request.assert_called_with("ai/GetFloatingCapacityLicenses", {
            "token": "token", "ProductId": 123, "IntervalStartUtc": 1800,
            "CapacityMode": "exceeded", "Page": 1, "Limit": 100})

        AI.get_expiring_licenses("token", 123, "90d", 456, True, 2, 10)
        send_request.assert_called_with("ai/GetExpiringLicenses", {
            "token": "token", "ProductId": 123, "Window": "90d", "CustomerId": 456,
            "IncludeBlockedLicenses": True, "Page": 2, "Limit": 10})

    @patch.object(HelperMethods, "send_request")
    def test_expiring_licenses_last_seen_filter_preserves_page_activity(self, send_request):
        report = {"result": 0, "licenses": [], "pageActivity": {"nextPage": 3, "noRecordedActivity": 1}}
        send_request.return_value = json.dumps(report)

        result = AI.get_expiring_licenses(
            "token", window="90d", page=2, limit=10, last_seen_days=30)

        send_request.assert_called_once_with("ai/GetExpiringLicenses", {
            "token": "token", "ProductId": 0, "Window": "90d", "IncludeBlockedLicenses": False,
            "LastSeenDays": 30, "Page": 2, "Limit": 10})
        self.assertEqual(result, (report, ""))


if __name__ == "__main__":
    unittest.main()
