"""Network name inside off-chain signed messages.

The three deployments share one key format, so without the network in the signed
bytes a signature made for Preprod would also pass on mainnet.
"""

from __future__ import annotations

from .errors import PhoenixKeyError

OFFCHAIN_NETWORK_PREFIX = "PHOENIXKEY_NET:"
CARDANO_NETWORKS = ("mainnet", "preprod", "preview")


def _refuse(code: str) -> PhoenixKeyError:
    return PhoenixKeyError(status=0, code=code, message=code)


def assert_cardano_network(network: str) -> None:
    """Exact names only: ``"Mainnet"``, ``" mainnet"`` and ``""`` are refused, never corrected."""
    if not isinstance(network, str) or network not in CARDANO_NETWORKS:
        raise _refuse("offchain_network_unknown")


def wrap_offchain_message(network: str, message: bytes) -> bytes:
    """The bytes to sign, or to check a signature against, for ``message`` on ``network``.

    ``preprod`` returns the same bytes; ``mainnet`` and ``preview`` put ASCII
    ``PHOENIXKEY_NET:<network>:`` in front. Apply it once, outermost; any hash runs
    over the result. Take ``network`` from your own configuration, never from a
    server response.

    Raises :class:`PhoenixKeyError` with code ``offchain_network_unknown``;
    ``offchain_message_not_bytes`` when ``message`` is not ``bytes`` (``str``,
    ``bytearray``, ``None``); or ``offchain_already_wrapped`` when ``message`` itself starts with
    ``PHOENIXKEY_NET:`` (on every network, Preprod included).
    """
    assert_cardano_network(network)
    if not isinstance(message, bytes):
        raise _refuse("offchain_message_not_bytes")
    if message.startswith(OFFCHAIN_NETWORK_PREFIX.encode("ascii")):
        raise _refuse("offchain_already_wrapped")
    if network == "preprod":
        return message
    return f"{OFFCHAIN_NETWORK_PREFIX}{network}:".encode("ascii") + message
