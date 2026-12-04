"""Reuse the provider in business calls; never print its bearer tokens."""

from sdk import AuthguardAuthnClient


def main():
    client = AuthguardAuthnClient.from_env()
    first = client.get_access_token()
    assert client.get_access_token() == first
    client.invalidate_access_token(first)
    next_token = client.get_access_token()
    assert first != next_token
    client.invalidate_access_token(first)
    assert client.get_access_token() == next_token
    print("AUTHGUARD_SDK_OK python")


if __name__ == "__main__":
    main()
