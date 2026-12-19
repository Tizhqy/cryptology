"""Offline demonstration of the same server identity check that ClientCore uses."""

from __future__ import annotations

import os

from shared.crypto import ServerIdentity, create_server_provider, verify_server_hello


def run_identity_demo() -> None:
    """Use throwaway identities only. No sockets or live relay state are involved."""
    expected, other = ServerIdentity(), ServerIdentity()
    pin = expected.fingerprint()
    provider = create_server_provider("ml-kem-768")
    print("\n[MITM] Çevrimdışı kimlik deneyi | Canlı oturumlar değişmez.")
    print(f"Beklenen kimlik A    {pin[:16]}…")
    print(f"Diğer kimlik B       {other.fingerprint()[:16]}…")
    print("Ekranda kısaltılmış izler var. Kontrol 64 karakterin tamamını kullanır.")

    def signed_hello(identity: ServerIdentity) -> tuple[bytes, bytes, str, str, bytes, bytes]:
        payload, _, _ = provider.create_server_hello("client-a")
        nonce = os.urandom(16)
        signature = identity.sign_server_hello(provider.method, "client-a", nonce, payload)
        return identity.public_key_bytes(), signature, provider.method, "client-a", nonce, payload

    hello_a, hello_b = signed_hello(expected), signed_hello(other)
    for label, hello, pinned in (
        ("1. A imzası, A sabit", hello_a, pin),
        ("2. B imzası, iz boş", hello_b, None),
        ("3. B imzası, A sabit", hello_b, pin),
    ):
        try:
            verify_server_hello(*hello, pinned_fingerprint=pinned)
        except ValueError as exc:
            if "fingerprint mismatch" in str(exc):
                print(f"{label}  -> RET | Sunucu parmak izi eşleşmedi.")
            else:
                print(f"{label}  -> HATA | {exc}")
        else:
            reason = "İmza ve kimlik eşleşti." if pinned else "İmza geçerli, beklenen kimlik kontrol edilmedi."
            print(f"{label}  -> KABUL | {reason}")
    print("Deney bitti. Bu izler yalnızca örnek kimliklere aittir.\n", flush=True)
