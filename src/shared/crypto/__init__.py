"""Crypto package initialization."""

from .aes_gcm import (
    AES_128_KEY_SIZE_BYTES,
    AES_GCM_OVERHEAD_BYTES,
    DIR_CLIENT_TO_SERVER,
    DIR_SERVER_TO_CLIENT,
    GCM_TAG_SIZE_BYTES,
    NONCE_SIZE_BYTES,
    SecureChannel,
    build_frame_aad,
)
from .dh_2048 import (
    DH_2048_GENERATOR_G,
    DH_2048_PRIME_P,
    DH_2048_PUBLIC_KEY_BYTES,
    DH_2048_SUBGROUP_Q,
    Dh2048ClientProvider,
    Dh2048ServerProvider,
    derive_dh_aes_128_key,
    validate_dh_public_bytes,
)
from .ecdh_p256 import (
    ECDH_P256_PUBLIC_KEY_BYTES,
    ECDH_P256_SHARED_SECRET_BYTES,
    EcdhP256ClientProvider,
    EcdhP256ServerProvider,
    derive_ecdh_aes_128_key,
    validate_ecdh_p256_public_bytes,
)
from .identity import ServerIdentity, verify_server_hello
from .key_exchange import (
    SUPPORTED_KEY_EXCHANGE_METHODS,
    ClientKeyExchangeProvider,
    RsaOaepClientProvider,
    RsaOaepServerProvider,
    ServerKeyExchangeProvider,
    compute_handshake_transcript_hash,
    create_client_provider,
    create_server_provider,
    derive_key_confirmation_mac,
    verify_key_confirmation_mac,
)
from .benchmark_runner import (
    BenchmarkTrialRecord,
    KeyExchangeBenchmarkRunner,
    estimate_wireshark_handshake_bytes,
)
from .metrics import KeyExchangeMeasurementRecorder, KeyExchangeMetrics, Stopwatch
from .ml_kem_768 import (
    ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_PUBLIC_KEY_BYTES,
    ML_KEM_768_SHARED_SECRET_BYTES,
    MlKem768ClientProvider,
    MlKem768ServerProvider,
    derive_mlkem_aes_128_key,
    validate_mlkem768_ciphertext_bytes,
    validate_mlkem768_public_bytes,
)
from .rsa_oaep import RSAKeyExchangeClient, RSAKeyExchangeServer

__all__ = [
    "AES_128_KEY_SIZE_BYTES",
    "AES_GCM_OVERHEAD_BYTES",
    "BenchmarkTrialRecord",
    "ClientKeyExchangeProvider",
    "DH_2048_GENERATOR_G",
    "DH_2048_PRIME_P",
    "DH_2048_PUBLIC_KEY_BYTES",
    "DH_2048_SUBGROUP_Q",
    "DIR_CLIENT_TO_SERVER",
    "DIR_SERVER_TO_CLIENT",
    "Dh2048ClientProvider",
    "Dh2048ServerProvider",
    "ECDH_P256_PUBLIC_KEY_BYTES",
    "ECDH_P256_SHARED_SECRET_BYTES",
    "EcdhP256ClientProvider",
    "EcdhP256ServerProvider",
    "GCM_TAG_SIZE_BYTES",
    "KeyExchangeBenchmarkRunner",
    "KeyExchangeMeasurementRecorder",
    "KeyExchangeMetrics",
    "ML_KEM_768_CIPHERTEXT_BYTES",
    "ML_KEM_768_PUBLIC_KEY_BYTES",
    "ML_KEM_768_SHARED_SECRET_BYTES",
    "MlKem768ClientProvider",
    "MlKem768ServerProvider",
    "NONCE_SIZE_BYTES",
    "RSAKeyExchangeClient",
    "RSAKeyExchangeServer",
    "RsaOaepClientProvider",
    "RsaOaepServerProvider",
    "SUPPORTED_KEY_EXCHANGE_METHODS",
    "SecureChannel",
    "ServerIdentity",
    "ServerKeyExchangeProvider",
    "Stopwatch",
    "build_frame_aad",
    "compute_handshake_transcript_hash",
    "create_client_provider",
    "create_server_provider",
    "derive_dh_aes_128_key",
    "derive_ecdh_aes_128_key",
    "derive_key_confirmation_mac",
    "derive_mlkem_aes_128_key",
    "estimate_wireshark_handshake_bytes",
    "verify_key_confirmation_mac",
    "verify_server_hello",
    "validate_dh_public_bytes",
    "validate_ecdh_p256_public_bytes",
    "validate_mlkem768_ciphertext_bytes",
    "validate_mlkem768_public_bytes",
]



