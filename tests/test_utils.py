from datetime import timedelta

from jose import utils


class TestUtils:
    def test_total_seconds(self):
        td = timedelta(seconds=5)

        assert utils.timedelta_total_seconds(td) == 5

    def test_is_ssh_key(self):
        assert utils.is_ssh_key(b"ssh-rsa AAAAB3NzaC1yc2E")
        assert utils.is_ssh_key(b"sk-ssh-ed25519@openssh.com AAAACnNr")
        assert utils.is_ssh_key(b"ssh-rsa-cert-v01@openssh.com AAAAHHNzaC")
        # A secret that merely contains a key-type name is not an SSH key.
        assert not utils.is_ssh_key(b"my-ssh-rsa-signing-secret-0123456789")
        assert not utils.is_ssh_key(b"plainsecret")

    def test_long_to_base64(self):
        assert utils.long_to_base64(0xDEADBEEF) == b"3q2-7w"
        assert utils.long_to_base64(0xCAFED00D, size=10) == b"AAAAAAAAyv7QDQ"
