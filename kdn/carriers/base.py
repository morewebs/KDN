"""Base Carrier Abstractions (`kdn.carriers.base`)."""

from __future__ import annotations

import abc
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict

from kdn.crypto import SessionCipher
from kdn.mux import KDNMux, MuxStream


@dataclass
class CarrierMetrics:
    carrier_name: str
    connected_at: float = field(default_factory=time.time)
    bytes_tx: int = 0
    bytes_rx: int = 0
    packets_tx: int = 0
    packets_rx: int = 0
    retransmits: int = 0
    ewma_rtt_ms: float = 50.0
    loss_rate: float = 0.0
    healthy: bool = True
    extra: Dict[str, object] = field(default_factory=dict)

    def update_rtt(self, sample_ms: float) -> None:
        self.ewma_rtt_ms = 0.75 * self.ewma_rtt_ms + 0.25 * max(0.1, sample_ms)


class CarrierSession:
    def __init__(
        self,
        carrier_id: str,
        carrier_type: str,
        mux: KDNMux,
        cipher: SessionCipher,
        metrics: CarrierMetrics,
        close_cb: Callable[[], Awaitable[None]],
    ) -> None:
        self.carrier_id = carrier_id
        self.carrier_type = carrier_type
        self.mux = mux
        self.cipher = cipher
        self.metrics = metrics
        self._close_cb = close_cb
        self.closed = False

    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> MuxStream:
        return await self.mux.open_stream(target_spec, timeout=timeout)

    async def probe_rtt(self, timeout: float = 5.0) -> float:
        rtt = await self.mux.ping(timeout=timeout)
        self.metrics.update_rtt(rtt)
        self.metrics.healthy = True
        return rtt

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            await self.mux.close()
            await self._close_cb()


class CarrierClient(abc.ABC):
    carrier_type: str = "abstract"

    @abc.abstractmethod
    async def connect(self) -> CarrierSession: ...


class CarrierServer(abc.ABC):
    carrier_type: str = "abstract"

    @abc.abstractmethod
    async def start(self) -> None: ...

    @abc.abstractmethod
    async def stop(self) -> None: ...
