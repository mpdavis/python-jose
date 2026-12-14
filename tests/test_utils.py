from datetime import timedelta

from jose import utils


class TestUtils:
    def test_total_seconds(self):
        td = timedelta(seconds=5)

        assert utils.timedelta_total_seconds(td) == 5

    def test_long_to_base64(self):
        assert utils.long_to_base64(0xDEADBEEF) == b"3q2-7w"
        assert utils.long_to_base64(0xCAFED00D, size=10) == b"AAAAAAAAyv7QDQ"

    def test_unsupported_critical_headers(self):
        assert utils.unsupported_critical_headers({"alg": "HS256"}) == []
        assert utils.unsupported_critical_headers({"crit": ["a", "b"], "a": 1, "b": 2}) == ["a", "b"]
        assert utils.unsupported_critical_headers({"crit": []}) == ["crit"]
        assert utils.unsupported_critical_headers({"crit": "a"}) == ["crit"]
        assert utils.unsupported_critical_headers({"crit": [1]}) == ["crit"]
